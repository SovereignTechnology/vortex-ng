//! The makers a wallet's rounds have used, kept beside the wallet file as `<wallet>.avoid` (issue #63), so that
//! each round of a `mix` (or a `coinjoin --avoid-used`) has new counterparties.
//!
//! One line per maker:
//!
//! - `maker <nick> <until>`: leave out this nick until the unix time `until`;
//! - `bond <txid>:<vout> <until>`: leave out whichever nick shows this fidelity bond until `until` (a maker
//!   takes a new nick when it restarts; its bond stays).
//!
//! Every read and write happens under an exclusive lock on the file, as for `<wallet>.claims`; expired lines are
//! dropped whenever the file is rewritten. A symbolic link is refused, and a line that is not one of the above
//! is an error: read as empty, the file would let a mix go back to a maker it already used. Nicks and outpoints
//! only: nothing here could spend.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use vortex_ng_core::bitcoin::OutPoint;
use vortex_ng_node::{Avoid, UsedMaker};
use vortex_ng_nostr::client::unix_now;

/// How long a maker stays left out after a round it took part in.
pub(crate) const AVOID_FOR_SECS: u64 = 7 * 24 * 3600;
/// An avoid file this large is not one this program wrote.
const MAX_BYTES: u64 = 4 * 1024 * 1024;
/// The longest nick taken: JoinMarket nicks are 16 characters, with room for other implementations.
const MAX_NICK: usize = 64;

/// The avoid file of one wallet.
pub(crate) struct AvoidLog {
    path: PathBuf,
}

#[derive(Default, Debug, PartialEq, Eq)]
struct State {
    makers: Vec<(String, u64)>,
    bonds: Vec<(OutPoint, u64)>,
}

/// A nick this file can keep: printable ASCII with no space (IRC nicks may hold `_`, `-` and the like).
fn nick_ok(nick: &str) -> bool {
    !nick.is_empty() && nick.len() <= MAX_NICK && nick.bytes().all(|b| b.is_ascii_graphic())
}

impl State {
    fn parse(text: &str, path: &Path) -> Result<State, String> {
        let mut state = State::default();
        for (number, line) in text.lines().enumerate() {
            let fields: Vec<&str> = line.split(' ').collect();
            let until = |text: &str| -> Option<u64> {
                (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| text.parse().ok())
                    .flatten()
            };
            let parsed = match fields.as_slice() {
                ["maker", nick, when] if nick_ok(nick) => {
                    until(when).map(|when| state.makers.push((nick.to_string(), when)))
                }
                ["bond", outpoint, when] => OutPoint::from_str(outpoint)
                    .ok()
                    .zip(until(when))
                    .map(|(outpoint, when)| state.bonds.push((outpoint, when))),
                _ => None,
            };
            if parsed.is_none() {
                return Err(format!(
                    "{}: line {} is not a maker or a bond to avoid",
                    path.display(),
                    number + 1
                ));
            }
        }
        Ok(state)
    }

    fn text(&self, now: u64) -> String {
        let mut text = String::new();
        for (nick, until) in self.makers.iter().filter(|(_, until)| *until > now) {
            text.push_str(&format!("maker {nick} {until}\n"));
        }
        for (bond, until) in self.bonds.iter().filter(|(_, until)| *until > now) {
            text.push_str(&format!("bond {bond} {until}\n"));
        }
        text
    }

    fn current(&self, now: u64) -> Avoid {
        Avoid {
            nicks: self
                .makers
                .iter()
                .filter(|(_, until)| *until > now)
                .map(|(nick, _)| nick.clone())
                .collect::<HashSet<_>>(),
            bonds: self
                .bonds
                .iter()
                .filter(|(_, until)| *until > now)
                .map(|(bond, _)| *bond)
                .collect(),
        }
    }
}

impl AvoidLog {
    /// The avoid file of the wallet file `wallet`. Nothing is created until a round is recorded.
    pub(crate) fn open(wallet: &Path) -> Result<AvoidLog, String> {
        let mut path = wallet.as_os_str().to_owned();
        path.push(".avoid");
        let log = AvoidLog {
            path: PathBuf::from(path),
        };
        // A file that is not an avoid file is an error now, not after a round.
        log.with_lock(false, |_, _| ((), false))?;
        Ok(log)
    }

    /// Run `change` on the file's lines under its lock; it returns its result and whether to rewrite the file.
    /// With `create`, a missing file is made; without, it is taken as empty and never written.
    fn with_lock<T>(
        &self,
        create: bool,
        change: impl FnOnce(&mut State, u64) -> (T, bool),
    ) -> Result<T, String> {
        let shown = |e: &dyn std::fmt::Display| format!("{}: {e}", self.path.display());
        match std::fs::symlink_metadata(&self.path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !create {
                    return Ok(change(&mut State::default(), unix_now()).0);
                }
            }
            Err(e) => return Err(shown(&e)),
            // A symbolic link is not followed: it is not a file this program wrote.
            Ok(meta) if !meta.is_file() => return Err(shown(&"not a file")),
            Ok(_) => {}
        }
        let mut file: File = crate::files::open_plain(
            &self.path,
            OpenOptions::new()
                .read(true)
                .write(create)
                .create(create)
                .truncate(false),
        )
        .map_err(|e| shown(&e))?;
        file.lock().map_err(|e| shown(&e))?;
        if file.metadata().map_err(|e| shown(&e))?.len() > MAX_BYTES {
            return Err(shown(&"too large to be an avoid file"));
        }
        let mut text = String::new();
        file.read_to_string(&mut text).map_err(|e| shown(&e))?;
        let mut state = State::parse(&text, &self.path)?;
        let now = unix_now();
        let (result, rewrite) = change(&mut state, now);
        if rewrite {
            if !create {
                return Err(shown(&"a write on a file opened to read"));
            }
            let fresh = state.text(now);
            file.seek(SeekFrom::Start(0)).map_err(|e| shown(&e))?;
            file.set_len(0).map_err(|e| shown(&e))?;
            file.write_all(fresh.as_bytes()).map_err(|e| shown(&e))?;
            file.sync_data().map_err(|e| shown(&e))?;
        }
        Ok(result)
    }

    /// The makers to leave out now.
    pub(crate) fn current(&self) -> Result<Avoid, String> {
        self.with_lock(false, |state, now| (state.current(now), false))
    }

    /// Leave out the makers of a round, and the bonds they showed, until `until`. A nick this file cannot keep
    /// does not keep the others, or any bond, out of it: they are written, then that nick is the error.
    pub(crate) fn record(&self, used: &[UsedMaker], until: u64) -> Result<(), String> {
        let refused = self.with_lock(true, |state, _| {
            let mut refused = 0;
            for maker in used {
                if nick_ok(&maker.nick) {
                    state.makers.retain(|(nick, _)| nick != &maker.nick);
                    state.makers.push((maker.nick.clone(), until));
                } else {
                    refused += 1;
                }
                if let Some(bond) = maker.bond {
                    state.bonds.retain(|(known, _)| *known != bond);
                    state.bonds.push((bond, until));
                }
            }
            (refused, true)
        })?;
        if refused > 0 {
            return Err(format!(
                "{refused} maker nick(s) are not ones this file can keep; the rest are kept"
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use vortex_ng_core::bitcoin::Txid;
    use vortex_ng_core::bitcoin::hashes::Hash;

    use super::*;

    fn bond(byte: u8) -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([byte; 32]),
            vout: 1,
        }
    }

    /// A new empty directory and the wallet path in it (the wallet file itself is never made).
    fn wallet_in_new_dir(name: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "vortex-ng-avoid-{name}-{}-{:016x}",
            std::process::id(),
            vortex_ng_core::tx::random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        let wallet = dir.join("w.wallet");
        (dir, wallet)
    }

    #[test]
    fn the_makers_of_a_round_are_left_out_after_a_restart() {
        let (dir, wallet) = wallet_in_new_dir("restart");
        let log = AvoidLog::open(&wallet).unwrap();
        assert_eq!(log.current().unwrap(), Avoid::default());
        let until = unix_now() + AVOID_FOR_SECS;
        log.record(
            &[
                UsedMaker {
                    nick: "J5makerA".into(),
                    bond: Some(bond(7)),
                },
                UsedMaker {
                    nick: "J5makerB".into(),
                    bond: None,
                },
            ],
            until,
        )
        .unwrap();
        // Another process, later: it reads the same file.
        let again = AvoidLog::open(&wallet).unwrap().current().unwrap();
        assert_eq!(
            again.nicks,
            HashSet::from(["J5makerA".to_string(), "J5makerB".to_string()])
        );
        assert_eq!(again.bonds, HashSet::from([bond(7)]));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_irc_nick_is_kept_and_a_nick_the_file_cannot_hold_keeps_out_nothing_else() {
        let (dir, wallet) = wallet_in_new_dir("nicks");
        let log = AvoidLog::open(&wallet).unwrap();
        let until = unix_now() + 60;
        log.record(
            &[UsedMaker {
                nick: "J5maker_a-1".into(),
                bond: None,
            }],
            until,
        )
        .unwrap();
        let refused = log.record(
            &[
                UsedMaker {
                    nick: "two words".into(),
                    bond: Some(bond(9)),
                },
                UsedMaker {
                    nick: "J5makerC".into(),
                    bond: None,
                },
            ],
            until,
        );
        assert!(refused.is_err());
        let now = log.current().unwrap();
        assert_eq!(
            now.nicks,
            HashSet::from(["J5maker_a-1".to_string(), "J5makerC".to_string()])
        );
        assert_eq!(now.bonds, HashSet::from([bond(9)]));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_expired_maker_is_used_again_and_dropped_from_the_file() {
        let (dir, wallet) = wallet_in_new_dir("expired");
        let log = AvoidLog::open(&wallet).unwrap();
        let past = unix_now() - 1;
        log.record(
            &[UsedMaker {
                nick: "J5old".into(),
                bond: Some(bond(1)),
            }],
            past,
        )
        .unwrap();
        assert_eq!(log.current().unwrap(), Avoid::default());
        log.record(
            &[UsedMaker {
                nick: "J5new".into(),
                bond: None,
            }],
            unix_now() + 60,
        )
        .unwrap();
        let text = std::fs::read_to_string(dir.join("w.wallet.avoid")).unwrap();
        assert!(
            !text.contains("J5old") && !text.contains(&bond(1).to_string()),
            "{text}"
        );
        assert!(text.contains("maker J5new "), "{text}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_damaged_line_or_a_link_is_refused() {
        let (dir, wallet) = wallet_in_new_dir("damaged");
        let file = dir.join("w.wallet.avoid");
        for damaged in [
            "maker J5a\n",
            "maker J5\u{7}a 1\n",
            "bond nothing 5\n",
            "makers J5a 1\n",
        ] {
            std::fs::write(&file, damaged).unwrap();
            assert!(AvoidLog::open(&wallet).is_err(), "{damaged:?}");
        }
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere"), &file).unwrap();
        assert!(AvoidLog::open(&wallet).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
