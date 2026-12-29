//! The PoDLE commitments a maker has seen used, kept beside the wallet file as `<wallet>.commitments`, so that
//! a restarted maker still refuses them (issue #52).
//!
//! One commitment per line, lowercase hex as makers broadcast it: `v <hex>` for one this maker verified
//! before it showed its coins, `a <hex>` for one announced by others (`!hp2`). A verified one is written and
//! synced to disk before the coins go out; an announced one is written without waiting for the disk. The
//! file is rewritten from what the maker remembers once it reaches [`REWRITE_AT`] lines, so a flood of
//! announcements, which cost nothing to send, cannot grow it without end.
//!
//! A last line cut short (a crash while writing it, or a write that failed) is dropped when the file is opened,
//! and before the next line is written. Any other line that is not a commitment is an error: read as empty, the
//! file would let used commitments see the coins again.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use vortex_ng_core::bitcoin::hex::{DisplayHex, FromHex};
use vortex_ng_maker::{CommitmentKeeper, MAX_COMMITMENTS, Seen};
use vortex_ng_round::files::beside;

/// Lines at which the file is rewritten: what the maker remembers is at most twice [`MAX_COMMITMENTS`].
const REWRITE_AT: usize = 3 * MAX_COMMITMENTS;
/// A line's length: the tag, a space, 64 hex digits and the newline.
const LINE_BYTES: u64 = 67;
/// Bytes past which announced commitments are no longer written, should rewriting keep failing (a line is
/// 67 bytes, so a rewritten file is under 14 MB, and one due for rewriting under 21 MB).
const ANNOUNCED_UP_TO: u64 = 32 * 1024 * 1024;
/// A file this large is not one this program wrote.
const MAX_BYTES: u64 = 2 * ANNOUNCED_UP_TO;

/// What a commitments file holds, oldest first.
pub(crate) type Remembered = Vec<(Seen, [u8; 32])>;

/// The commitments file of one maker.
pub(crate) struct SeenLog {
    path: PathBuf,
    /// Open to append, its last line whole; `None` after a rewrite or a write that failed, until the next line
    /// ([`SeenLog::writer`]).
    file: Option<File>,
    /// The file's length.
    size: u64,
    lines: usize,
    rewrite_at: usize,
}

fn tag(seen: Seen) -> char {
    match seen {
        Seen::Verified => 'v',
        Seen::Announced => 'a',
    }
}

fn line(seen: Seen, commitment: &[u8; 32]) -> String {
    format!("{} {}\n", tag(seen), commitment.to_lower_hex_string())
}

fn parse(line: &str) -> Option<(Seen, [u8; 32])> {
    let (seen, hex) = match line.split_once(' ')? {
        ("v", hex) => (Seen::Verified, hex),
        ("a", hex) => (Seen::Announced, hex),
        _ => return None,
    };
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    <[u8; 32]>::from_hex(hex)
        .ok()
        .map(|commitment| (seen, commitment))
}

/// The length of a commitments file up to its last newline: what follows is a line cut short.
fn whole_lines(file: &mut File) -> std::io::Result<u64> {
    let from = file.metadata()?.len().saturating_sub(LINE_BYTES);
    file.seek(SeekFrom::Start(from))?;
    let mut tail = Vec::new();
    file.read_to_end(&mut tail)?;
    match tail.iter().rposition(|byte| *byte == b'\n') {
        Some(at) => Ok(from + at as u64 + 1),
        None if from == 0 => Ok(0),
        None => Err(std::io::Error::other("its last line is not a commitment")),
    }
}

/// Make a new file's directory entry durable.
fn sync_dir(path: &Path) -> std::io::Result<()> {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => File::open(dir)?.sync_all(),
        _ => File::open(".")?.sync_all(),
    }
}

impl SeenLog {
    /// The log of the wallet file `wallet`, and what it holds, oldest first: nothing when there is no file yet.
    pub(crate) fn open(wallet: &Path) -> Result<(SeenLog, Remembered), String> {
        let path = beside(wallet, ".commitments")?;
        let shown = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
        // A symbolic link is not followed: it is not a file this program wrote.
        let existed = match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(shown(&e)),
            Ok(meta) if !meta.is_file() => return Err(shown(&"not a file")),
            Ok(meta) if meta.len() > MAX_BYTES => {
                return Err(shown(&"too large to be a commitments file"));
            }
            Ok(_) => true,
        };
        let text = if existed {
            let mut text = String::new();
            vortex_ng_round::files::open_plain(&path, OpenOptions::new().read(true))
                .and_then(|mut file| file.read_to_string(&mut text))
                .map_err(|e| shown(&e))?;
            text
        } else {
            String::new()
        };
        // A last line without its newline was cut short: drop it, on disk too, so the next line starts clean.
        let whole = text.rfind('\n').map_or(0, |at| at + 1);
        if whole < text.len() {
            vortex_ng_round::files::open_plain(&path, OpenOptions::new().write(true))
                .and_then(|file| {
                    file.set_len(whole as u64)?;
                    file.sync_all()
                })
                .map_err(|e| shown(&e))?;
        }
        let mut remembered = Vec::new();
        for (number, text) in text[..whole].lines().enumerate() {
            let entry = parse(text)
                .ok_or_else(|| shown(&format!("line {} is not a commitment", number + 1)))?;
            remembered.push(entry);
        }
        if !existed {
            vortex_ng_round::files::make_beside(wallet, &path).map_err(|e| shown(&e))?;
        }
        let file = vortex_ng_round::files::open_plain(&path, OpenOptions::new().append(true))
            .map_err(|e| shown(&e))?;
        if !existed {
            sync_dir(&path).map_err(|e| shown(&e))?;
        }
        let log = SeenLog {
            path,
            file: Some(file),
            size: whole as u64,
            lines: remembered.len(),
            rewrite_at: REWRITE_AT,
        };
        Ok((log, remembered))
    }

    /// The file to append to. A rewrite may put a new file at `path` and still fail after that, so whether it
    /// succeeded or not, the next line goes to the file `path` names by then: in one that no longer has a name it
    /// would be lost. What a failed write left of its line is cut off first, or the next would run into it. An
    /// error when there is no file to open, or it cannot be cut.
    fn writer(&mut self) -> std::io::Result<&mut File> {
        let file = match self.file.take() {
            Some(file) => file,
            None => {
                let mut file = vortex_ng_round::files::open_plain(
                    &self.path,
                    OpenOptions::new().read(true).append(true),
                )?;
                self.size = whole_lines(&mut file)?;
                if self.size < file.metadata()?.len() {
                    file.set_len(self.size)?;
                }
                file
            }
        };
        Ok(self.file.insert(file))
    }

    #[cfg(test)]
    fn rewrite_at(mut self, lines: usize) -> SeenLog {
        self.rewrite_at = lines;
        self
    }

    #[cfg(test)]
    fn fail_writes(&mut self) -> std::io::Result<()> {
        self.file = Some(OpenOptions::new().append(true).open("/dev/full")?);
        Ok(())
    }
}

impl CommitmentKeeper for SeenLog {
    fn keep(&mut self, seen: Seen, commitment: &[u8; 32]) -> Result<(), String> {
        if seen == Seen::Announced && self.size >= ANNOUNCED_UP_TO {
            return Ok(());
        }
        let text = line(seen, commitment);
        let written = self.writer().and_then(|file| {
            file.write_all(text.as_bytes())?;
            match seen {
                Seen::Verified => file.sync_data(),
                Seen::Announced => Ok(()),
            }
        });
        match written {
            Ok(()) => {
                self.size += text.len() as u64;
                self.lines += 1;
                Ok(())
            }
            Err(e) => {
                // Part of the line may be in the file: `writer` cuts it off before the next one.
                self.file = None;
                Err(format!("{}: {e}", self.path.display()))
            }
        }
    }

    fn wants_rewrite(&self) -> bool {
        self.lines >= self.rewrite_at
    }

    fn rewrite(&mut self, remembered: &[(Seen, [u8; 32])]) -> Result<(), String> {
        let mut text = String::with_capacity(remembered.len() * 67);
        for (seen, commitment) in remembered {
            text.push_str(&line(*seen, commitment));
        }
        self.file = None;
        match vortex_ng_round::files::replace(&self.path, &text) {
            Ok(()) => {
                self.size = text.len() as u64;
                self.lines = remembered.len();
                self.rewrite_at = REWRITE_AT.max(remembered.len() + MAX_COMMITMENTS);
                Ok(())
            }
            Err(e) => {
                // The old file stands, or the new one is there after all; try again after a good many more lines.
                self.rewrite_at = self.lines + MAX_COMMITMENTS;
                Err(format!("{}: {e}", self.path.display()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::time::{Duration, Instant};

    use vortex_ng_core::offer::Pit;
    use vortex_ng_node::UsedMaker;
    use vortex_ng_round::avoid::AvoidLog;
    use vortex_ng_round::claims::Claims;
    use vortex_ng_round::podle_log::PodleLog;

    use super::*;

    fn wallet_in_new_dir(name: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "vortex-ng-seen-log-{name}-{}-{:016x}",
            std::process::id(),
            vortex_ng_core::tx::random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        let wallet = dir.join("wallet.json");
        (dir, wallet)
    }

    fn a_maker() -> UsedMaker {
        UsedMaker {
            nick: "J5maker".to_string(),
            bond: None,
        }
    }

    #[test]
    fn whatever_root_keeps_beside_a_wallet_belongs_to_the_wallets_user() {
        let (dir, wallet) = wallet_in_new_dir("owner");
        std::fs::write(&wallet, "").unwrap();
        // Only root can give a file away, and only root's commands need this.
        if std::os::unix::fs::chown(&wallet, Some(4_321), Some(4_322)).is_err() {
            eprintln!("not checked: this needs root");
            return;
        }
        SeenLog::open(&wallet).unwrap();
        let soon = Instant::now() + Duration::from_secs(60);
        let mut podle = PodleLog::open(&wallet).unwrap();
        assert!(podle.record(&[1; 32], soon).unwrap());
        let avoid = AvoidLog::open(&wallet).unwrap();
        avoid.record(&[a_maker()], u64::MAX).unwrap();
        Claims::open(&wallet).unwrap().check_writable().unwrap();
        for name in ["commitments", "podle", "avoid", "claims"] {
            let file = std::fs::metadata(dir.join(format!("wallet.json.{name}"))).unwrap();
            assert_eq!((file.uid(), file.gid()), (4_321, 4_322), "{name}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_wallet_has_the_same_files_beside_it_by_whatever_name_it_is_opened() {
        let (dir, wallet) = wallet_in_new_dir("names");
        std::fs::write(&wallet, "").unwrap();
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&wallet, &link).unwrap();
        let soon = Instant::now() + Duration::from_secs(60);
        for (named, first) in [(&link, true), (&wallet, false)] {
            let (mut log, remembered) = SeenLog::open(named).unwrap();
            assert_eq!(remembered.is_empty(), first);
            log.keep(Seen::Verified, &[1; 32]).unwrap();
            let mut podle = PodleLog::open(named).unwrap();
            assert_eq!(podle.record(&[1; 32], soon).unwrap(), first);
            let avoid = AvoidLog::open(named).unwrap();
            assert_eq!(avoid.current().unwrap().nicks.is_empty(), first);
            avoid.record(&[a_maker()], u64::MAX).unwrap();
            let claims = Claims::open(named).unwrap();
            assert_eq!(claims.signs_in_ring(Pit::Sw0, 0, false, 7), Ok(first));
            // An address that was shown under one name is not a new one under the other.
            let shown = claims.show(Pit::Sw0, (0, false), 1, true).unwrap();
            assert_eq!(shown.0, if first { 0 } else { 1 });
        }
        for name in ["commitments", "podle", "avoid", "claims"] {
            assert!(dir.join(format!("wallet.json.{name}")).exists(), "{name}");
            assert!(!dir.join(format!("link.json.{name}")).exists(), "{name}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn what_was_seen_is_read_back_in_order() {
        let (dir, wallet) = wallet_in_new_dir("order");
        let (mut log, remembered) = SeenLog::open(&wallet).unwrap();
        assert!(remembered.is_empty());
        log.keep(Seen::Announced, &[0xab; 32]).unwrap();
        log.keep(Seen::Verified, &[0x01; 32]).unwrap();
        drop(log);

        let (mut log, remembered) = SeenLog::open(&wallet).unwrap();
        assert_eq!(
            remembered,
            vec![(Seen::Announced, [0xab; 32]), (Seen::Verified, [0x01; 32])]
        );
        log.keep(Seen::Announced, &[0x02; 32]).unwrap();
        let file = dir.join("wallet.json.commitments");
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!(
                "a {}\nv {}\na {}\n",
                "ab".repeat(32),
                "01".repeat(32),
                "02".repeat(32)
            )
        );
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_line_cut_short_is_dropped_and_any_other_damage_refused() {
        let (dir, wallet) = wallet_in_new_dir("damage");
        let file = dir.join("wallet.json.commitments");
        let good = format!("v {}\n", "ab".repeat(32));

        // A crash while writing the last line: it goes, the rest stays, and the file is whole again.
        std::fs::write(&file, format!("{good}a {}", "cd".repeat(20))).unwrap();
        let (mut log, remembered) = SeenLog::open(&wallet).unwrap();
        assert_eq!(remembered, vec![(Seen::Verified, [0xab; 32])]);
        log.keep(Seen::Announced, &[0xcd; 32]).unwrap();
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!("{good}a {}\n", "cd".repeat(32))
        );

        for damaged in [
            format!("{good}not a commitment\n"),
            format!("{good}v {}\n", "AB".repeat(32)),
            format!("{good}x {}\n", "ab".repeat(32)),
            format!("{good}v {}\n", "ab".repeat(31)),
            format!("{good}v  {}\n", "ab".repeat(32)),
        ] {
            std::fs::write(&file, &damaged).unwrap();
            let refused = SeenLog::open(&wallet).err().unwrap();
            assert!(refused.contains("line 2 is not a commitment"), "{refused}");
        }
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert!(SeenLog::open(&wallet).err().unwrap().contains("not a file"));
        std::fs::remove_dir(&file).unwrap();
        let elsewhere = dir.join("elsewhere");
        std::fs::write(&elsewhere, &good).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &file).unwrap();
        assert!(SeenLog::open(&wallet).err().unwrap().contains("not a file"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_file_is_rewritten_from_what_is_remembered() {
        let (dir, wallet) = wallet_in_new_dir("rewrite");
        let (log, _) = SeenLog::open(&wallet).unwrap();
        let mut log = log.rewrite_at(4);
        // A link left where the new file goes is replaced, not written through.
        let elsewhere = dir.join("elsewhere");
        std::fs::write(&elsewhere, "untouched").unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.join("wallet.json.commitments.new")).unwrap();
        for byte in 1..=3u8 {
            log.keep(Seen::Announced, &[byte; 32]).unwrap();
            assert!(!log.wants_rewrite());
        }
        log.keep(Seen::Verified, &[9; 32]).unwrap();
        assert!(log.wants_rewrite());
        let kept = [(Seen::Verified, [9; 32]), (Seen::Announced, [3; 32])];
        log.rewrite(&kept).unwrap();
        assert!(!log.wants_rewrite());
        log.keep(Seen::Announced, &[4; 32]).unwrap();
        drop(log);
        let (_, remembered) = SeenLog::open(&wallet).unwrap();
        assert_eq!(
            remembered,
            vec![
                (Seen::Verified, [9; 32]),
                (Seen::Announced, [3; 32]),
                (Seen::Announced, [4; 32])
            ]
        );
        assert!(!dir.join("wallet.json.commitments.new").exists());
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "untouched");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn after_a_rewrite_that_fails_lines_go_to_the_file_with_the_name() {
        let (dir, wallet) = wallet_in_new_dir("failed-rewrite");
        let (mut log, _) = SeenLog::open(&wallet).unwrap();
        log.keep(Seen::Verified, &[1; 32]).unwrap();
        // A directory where the new file goes: the rewrite fails and the old file stands.
        let fresh = dir.join("wallet.json.commitments.new");
        std::fs::create_dir(&fresh).unwrap();
        assert!(log.rewrite(&[(Seen::Verified, [1; 32])]).is_err());
        log.keep(Seen::Verified, &[2; 32]).unwrap();
        // It fails after the new file took the name, as when the directory cannot be synced.
        assert!(log.rewrite(&[(Seen::Verified, [1; 32])]).is_err());
        let file = dir.join("wallet.json.commitments");
        let put = dir.join("put");
        std::fs::write(&put, line(Seen::Verified, &[7; 32])).unwrap();
        std::fs::rename(&put, &file).unwrap();
        log.keep(Seen::Verified, &[3; 32]).unwrap();
        let (_, remembered) = SeenLog::open(&wallet).unwrap();
        assert_eq!(
            remembered,
            vec![(Seen::Verified, [7; 32]), (Seen::Verified, [3; 32])]
        );
        // With no file to write to, nothing passes for kept, until there is one again.
        assert!(log.rewrite(&[]).is_err());
        std::fs::rename(&file, &put).unwrap();
        assert!(log.keep(Seen::Verified, &[4; 32]).is_err());
        std::fs::rename(&put, &file).unwrap();
        log.keep(Seen::Verified, &[4; 32]).unwrap();
        let (_, remembered) = SeenLog::open(&wallet).unwrap();
        assert_eq!(remembered.len(), 3);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_write_that_fails_is_an_error() {
        let (dir, wallet) = wallet_in_new_dir("full");
        let (mut log, _) = SeenLog::open(&wallet).unwrap();
        for seen in [Seen::Verified, Seen::Announced] {
            log.fail_writes().unwrap();
            assert!(log.keep(seen, &[1; 32]).is_err());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn what_a_failed_write_left_is_cut_off_before_the_next_line() {
        let (dir, wallet) = wallet_in_new_dir("partial");
        let file = dir.join("wallet.json.commitments");
        let (mut log, _) = SeenLog::open(&wallet).unwrap();
        for byte in 1..=3 {
            log.keep(Seen::Verified, &[byte; 32]).unwrap();
        }
        let kept = |bytes: &[u8]| -> String {
            bytes
                .iter()
                .map(|byte| line(Seen::Verified, &[*byte; 32]))
                .collect()
        };
        // The second time, the file with the name is a shorter one than the maker wrote.
        for (whole, next) in [(kept(&[1, 2, 3]), 4), (kept(&[7]), 5), (String::new(), 6)] {
            let part = &line(Seen::Verified, &[next; 32])[..66];
            std::fs::write(&file, format!("{whole}{part}")).unwrap();
            log.fail_writes().unwrap();
            assert!(log.keep(Seen::Verified, &[next; 32]).is_err());
            log.keep(Seen::Verified, &[next; 32]).unwrap();
            let text = std::fs::read_to_string(&file).unwrap();
            assert_eq!(text, whole + &kept(&[next]));
            assert_eq!(log.size, text.len() as u64);
        }
        // A last line longer than any this program writes is left alone, and nothing passes for kept.
        let other = "x".repeat(68);
        std::fs::write(&file, &other).unwrap();
        log.fail_writes().unwrap();
        for _ in 0..2 {
            assert!(log.keep(Seen::Verified, &[8; 32]).is_err());
        }
        assert_eq!(std::fs::read_to_string(&file).unwrap(), other);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
