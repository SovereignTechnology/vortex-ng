//! The PoDLE commitments a wallet has used, kept beside the wallet file as `<wallet>.podle`.
//!
//! A commitment is spent the moment it is sent: makers broadcast it (`!hp2`) and refuse it from then on,
//! whether or not the round completes. A taker that forgot would offer the same commitment again and be
//! refused by every maker that saw it. So each commitment is written here, and synced to disk, before it is
//! sent.
//!
//! Commands on the same wallet in different processes share the file: a commitment is recorded only under an
//! exclusive lock on it, and only if no other command recorded it first (`record`).
//!
//! One commitment per line, as makers broadcast it (the SHA-256 of the PoDLE's second point, lowercase hex):
//! the file says nothing the relays have not seen, and nothing about which coin a commitment was made from.

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use vortex_ng_core::bitcoin::hex::DisplayHex;

use crate::files::{beside, make_beside, open_plain};

/// A log is never this large (each coin has three commitments).
const MAX_BYTES: u64 = 4 * 1024 * 1024;

/// The commitments used so far, and where they are kept.
pub struct PodleLog {
    path: PathBuf,
    /// The wallet file it lies beside.
    wallet: PathBuf,
    used: HashSet<String>,
}

impl PodleLog {
    /// The log of the wallet file `wallet`: empty when there is none yet. A file that is not a log is an
    /// error, never an empty log.
    pub fn open(wallet: &Path) -> Result<PodleLog, String> {
        let path = beside(wallet, ".podle")?;
        let shown = |e: std::io::Error| format!("{}: {e}", path.display());
        let mut text = String::new();
        match open_plain(&path, OpenOptions::new().read(true)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(shown(e)),
            Ok(mut file) => {
                if file.metadata().map_err(shown)?.len() > MAX_BYTES {
                    return Err(format!(
                        "{}: too large to be a commitment log",
                        path.display()
                    ));
                }
                file.read_to_string(&mut text).map_err(shown)?;
            }
        }
        let used = parse(&path, &text)?;
        let wallet = wallet.to_owned();
        Ok(PodleLog { path, wallet, used })
    }

    /// Whether `commitment` was used before.
    pub fn contains(&self, commitment: &[u8; 32]) -> bool {
        self.used.contains(&commitment.to_lower_hex_string())
    }

    /// Note `commitment` as used, on disk before returning: `true`. If another command recorded it since this
    /// log was read, `false`, and nothing is written (the log then knows every commitment on disk). The file is
    /// read and written under an exclusive lock, so of two commands recording the same commitment one gets
    /// `false`. An older vortex-ng takes no lock, so that holds only while none runs on the wallet. Nothing is written at or after `by` either (waiting for the lock included): an error. A write
    /// that finishes at or after `by` is an error too; the commitment then counts as used all the same.
    pub fn record(&mut self, commitment: &[u8; 32], by: Instant) -> Result<bool, String> {
        let shown = |e: std::io::Error| format!("{}: {e}", self.path.display());
        let line = commitment.to_lower_hex_string();
        let mut file = make_beside(&self.wallet, &self.path)
            .and_then(|()| open_plain(&self.path, OpenOptions::new().read(true).append(true)))
            .map_err(shown)?;
        // The lock goes with the file.
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if Instant::now() < by => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(std::fs::TryLockError::WouldBlock) => return Err(self.late()),
                Err(std::fs::TryLockError::Error(e)) => return Err(shown(e)),
            }
        }
        if file.metadata().map_err(shown)?.len() > MAX_BYTES {
            return Err(format!(
                "{}: too large to be a commitment log",
                self.path.display()
            ));
        }
        let mut text = String::new();
        file.read_to_string(&mut text).map_err(shown)?;
        self.used.extend(parse(&self.path, &text)?);
        if self.used.contains(&line) {
            return Ok(false);
        }
        // A log whose last line has no newline (written by hand, say) gets one first, or the two would run together.
        let entry = if text.is_empty() || text.ends_with('\n') {
            format!("{line}\n")
        } else {
            format!("\n{line}\n")
        };
        if (text.len() + entry.len()) as u64 > MAX_BYTES {
            return Err(format!(
                "{}: too large to be a commitment log",
                self.path.display()
            ));
        }
        if Instant::now() >= by {
            return Err(self.late());
        }
        // A write that fails partway leaves the log as it is: its last line may be broken, and then every command
        // refuses the log until it is mended. Nothing here cuts it back, and the error gives no rule for cutting
        // it: an older vortex-ng takes no lock, nor adds a newline first, so the broken line can hold its
        // commitments too, run on from a last line without a newline or split around this write's piece. A line
        // cut by any rule could lose a used commitment, and the log would then hand it out again.
        file.write_all(entry.as_bytes()).map_err(|e| {
            format!(
                "{}: {e}: no maker was filled. The log may now end in a broken line, and every command refuses it \
                 until it is mended by hand. Stop every command on this wallet and keep a copy of the log. A \
                 broken line can hold whole commitments, parts of them, or both, from this command and from an \
                 older vortex-ng, which takes no lock (run none on this wallet beside this one): mend it only if \
                 you know where each commitment on it begins and ends, keeping every one that may have been used \
                 on a line of its own. If you do not, leave the log as it is: refusing to run is safer than using \
                 a commitment again",
                self.path.display()
            )
        })?;
        file.sync_all().map_err(shown)?;
        // Its directory too: a log this write made, or one a command made and crashed before syncing, could
        // otherwise be lost whole in a crash, with every commitment in it.
        let synced = sync_dir(&self.path);
        self.used.insert(line);
        synced.map_err(|e| {
            format!(
                "{}: {e}: the commitment is in the log, but its directory could not be synced: no maker was filled",
                self.path.display()
            )
        })?;
        // On disk, but too late to be used: the caller's time (its coins' hold, say) may be over.
        if Instant::now() >= by {
            return Err(format!(
                "{}: the commitment was recorded too late to be used: no maker was filled, run it again to pick \
                 another",
                self.path.display()
            ));
        }
        Ok(true)
    }

    fn late(&self) -> String {
        format!(
            "{}: the commitment could not be recorded in time: no maker was filled",
            self.path.display()
        )
    }
}

/// Sync the directory that holds `path`, so that a file made there survives a crash.
fn sync_dir(path: &Path) -> std::io::Result<()> {
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    std::fs::File::open(dir)?.sync_all()
}

/// The commitments in a log's text. Anything else in it is an error: read as empty, a damaged log would hand
/// out used commitments again.
fn parse(path: &Path, text: &str) -> Result<HashSet<String>, String> {
    let mut used = HashSet::new();
    for (number, line) in text.lines().enumerate() {
        let ok = line.len() == 64 && line.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !ok {
            return Err(format!(
                "{}: line {} is not a commitment",
                path.display(),
                number + 1
            ));
        }
        used.insert(line.to_string());
    }
    Ok(used)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn later() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    #[test]
    fn a_link_in_the_logs_place_is_neither_read_nor_written_through() {
        let dir = std::env::temp_dir().join(format!(
            "vortex-ng-podle-link-{}-{:016x}",
            std::process::id(),
            vortex_ng_core::tx::random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        let wallet = dir.join("wallet.json");
        let mut log = PodleLog::open(&wallet).unwrap();
        // An empty file elsewhere would pass for a log that knows of no commitment.
        let elsewhere = dir.join("elsewhere");
        std::fs::write(&elsewhere, "").unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.join("wallet.json.podle")).unwrap();
        assert!(PodleLog::open(&wallet).err().unwrap().contains("link"));
        assert!(log.record(&[1; 32], later()).unwrap_err().contains("link"));
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn commitments_are_remembered_across_runs() {
        let dir = std::env::temp_dir().join(format!(
            "vortex-ng-podle-log-{}-{:016x}",
            std::process::id(),
            vortex_ng_core::tx::random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        let wallet = dir.join("wallet.json");
        let (a, b) = ([0xab; 32], [0x01; 32]);

        let mut log = PodleLog::open(&wallet).unwrap();
        // Another command's view, read before anything was recorded.
        let mut stale = PodleLog::open(&wallet).unwrap();
        assert!(!log.contains(&a));
        assert!(log.record(&a, later()).unwrap());
        assert!(log.contains(&a) && !log.contains(&b));

        // That command, having picked `a` too, may not send it: and it learns that `a` is used.
        assert!(!stale.contains(&a));
        assert!(!stale.record(&a, later()).unwrap());
        assert!(stale.contains(&a));

        // Another run sees it, and adds to it.
        let mut log = PodleLog::open(&wallet).unwrap();
        assert!(log.contains(&a) && !log.contains(&b));
        assert!(log.record(&b, later()).unwrap());
        let file = dir.join("wallet.json.podle");
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!("{}\n{}\n", "ab".repeat(32), "01".repeat(32))
        );
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // A last line without its newline is read, and the next commitment goes on a line of its own.
        let c = [0x02; 32];
        std::fs::write(&file, "01".repeat(32)).unwrap();
        let mut log = PodleLog::open(&wallet).unwrap();
        assert!(log.contains(&b) && log.record(&c, later()).unwrap());
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!("{}\n{}\n", "01".repeat(32), "02".repeat(32))
        );
        // A record that would take the log past its size is refused, and writes nothing.
        let full = format!("{}\n", "ab".repeat(32)).repeat((MAX_BYTES / 65) as usize);
        std::fs::write(&file, &full).unwrap();
        let mut log = PodleLog::open(&wallet).unwrap();
        assert!(log.record(&c, later()).unwrap_err().contains("too large"));
        assert_eq!(std::fs::metadata(&file).unwrap().len(), full.len() as u64);

        // Nothing is recorded past its time: nor while another command holds the log until then.
        std::fs::write(&file, "").unwrap();
        let mut log = PodleLog::open(&wallet).unwrap();
        assert!(
            log.record(&c, Instant::now())
                .unwrap_err()
                .contains("in time")
        );
        let holder = std::fs::File::open(&file).unwrap();
        holder.lock().unwrap();
        let by = Instant::now() + Duration::from_millis(300);
        assert!(log.record(&c, by).unwrap_err().contains("in time"));
        assert!(Instant::now() >= by);
        drop(holder);
        assert_eq!(std::fs::metadata(&file).unwrap().len(), 0);
        assert!(log.record(&c, later()).unwrap());

        // Deadlines that pass before, while or after the commitment is written: whatever is on disk counts as
        // used, a record refused before writing leaves nothing, and one written too late is refused too.
        for n in 0..64u8 {
            let commitment = [0x40 + n; 32];
            let by = Instant::now() + Duration::from_micros(u64::from(n) * 50);
            let result = log.record(&commitment, by);
            let on_disk = PodleLog::open(&wallet).unwrap().contains(&commitment);
            assert_eq!(log.contains(&commitment), on_disk, "{n}: {result:?}");
            match result {
                Ok(written) => assert!(written && on_disk, "{n}"),
                Err(why) if why.contains("in time") => assert!(!on_disk, "{n}"),
                Err(why) => assert!(why.contains("too late") && on_disk, "{n}: {why}"),
            }
        }

        // A damaged log is an error: read as empty, it would hand out used commitments again.
        std::fs::write(&file, format!("{}\nnot a commitment\n", "ab".repeat(32))).unwrap();
        let damaged = PodleLog::open(&wallet).err().unwrap();
        assert!(damaged.contains("line 2"), "{damaged}");
        std::fs::write(&file, "AB".repeat(32)).unwrap();
        assert!(PodleLog::open(&wallet).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_directory_synced_is_the_one_that_holds_the_log() {
        // A bare name is in the working directory.
        sync_dir(Path::new("wallet.json.podle")).unwrap();
        sync_dir(&std::env::temp_dir().join("wallet.json.podle")).unwrap();
        assert!(sync_dir(Path::new("/vortex-ng-no-such-directory/wallet.json.podle")).is_err());
    }
}
