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
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use vortex_ng_core::bitcoin::hex::DisplayHex;

/// A log is never this large (each coin has three commitments).
const MAX_BYTES: u64 = 4 * 1024 * 1024;

/// The commitments used so far, and where they are kept.
pub(crate) struct PodleLog {
    path: PathBuf,
    used: HashSet<String>,
}

impl PodleLog {
    /// The log of the wallet file `wallet`: empty when there is none yet. A file that is not a log is an
    /// error, never an empty log.
    pub(crate) fn open(wallet: &Path) -> Result<PodleLog, String> {
        let mut path = wallet.as_os_str().to_owned();
        path.push(".podle");
        let path = PathBuf::from(path);
        let text = match std::fs::metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
            Ok(meta) if meta.len() > MAX_BYTES => {
                return Err(format!(
                    "{}: too large to be a commitment log",
                    path.display()
                ));
            }
            Ok(_) => {
                std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?
            }
        };
        let used = parse(&path, &text)?;
        Ok(PodleLog { path, used })
    }

    /// Whether `commitment` was used before.
    pub(crate) fn contains(&self, commitment: &[u8; 32]) -> bool {
        self.used.contains(&commitment.to_lower_hex_string())
    }

    /// Note `commitment` as used, on disk before returning: `true`. If another command recorded it since this
    /// log was read, `false`, and nothing is written (the log then knows every commitment on disk). The file is
    /// read and written under an exclusive lock, so of two commands recording the same commitment one gets
    /// `false`. Nothing is written at or after `by` either (waiting for the lock included): an error. A write
    /// that finishes at or after `by` is an error too; the commitment then counts as used all the same.
    pub(crate) fn record(&mut self, commitment: &[u8; 32], by: Instant) -> Result<bool, String> {
        let shown = |e: std::io::Error| format!("{}: {e}", self.path.display());
        let line = commitment.to_lower_hex_string();
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&self.path)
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
        // A write that fails partway would leave a broken last line, and the log unreadable: it is cut back,
        // unless something else was written after the log as read (an older vortex-ng takes no lock).
        if let Err(e) = file.write_all(entry.as_bytes()) {
            let _ = cut_back(&mut file, text.len() as u64, entry.as_bytes());
            return Err(shown(e));
        }
        file.sync_all().map_err(shown)?;
        self.used.insert(line);
        // On disk, but too late to be used: the caller's time (its coins' hold, say) may be over.
        if Instant::now() >= by {
            return Err(format!(
                "{}: the commitment was recorded too late to be used: nothing was sent, run it again to pick \
                 another",
                self.path.display()
            ));
        }
        Ok(true)
    }

    fn late(&self) -> String {
        format!(
            "{}: the commitment could not be recorded in time: nothing was sent",
            self.path.display()
        )
    }
}

/// Cut `file` back to `len` if all that follows it is part of `entry`, the line a failed write left. Anything
/// else there (another writer's line, or all of `entry`, which this write did not finish) is kept: the log
/// may then be unreadable until it is mended, but no record of a used commitment is lost.
fn cut_back(file: &mut std::fs::File, len: u64, entry: &[u8]) -> std::io::Result<()> {
    let mut tail = Vec::new();
    file.seek(SeekFrom::Start(len))?;
    (&*file).take(entry.len() as u64).read_to_end(&mut tail)?;
    if tail.len() < entry.len() && entry.starts_with(&tail) {
        file.set_len(len)?;
    }
    Ok(())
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

        // A failed append is cut back only while nothing but its own part line follows the log as read.
        let entry = format!("{}\n", "cd".repeat(32));
        for (after, kept) in [
            (entry[..20].to_string(), false),
            (format!("{}\n", "ef".repeat(32)), true),
            (entry.clone(), true),
            (format!("{}{}\n", &entry[..20], "ef".repeat(32)), true),
        ] {
            std::fs::write(&file, format!("{}\n{after}", "ab".repeat(32))).unwrap();
            let mut handle = std::fs::OpenOptions::new()
                .read(true)
                .append(true)
                .open(&file)
                .unwrap();
            cut_back(&mut handle, 65, entry.as_bytes()).unwrap();
            let length = std::fs::metadata(&file).unwrap().len();
            assert_eq!(
                length,
                if kept { 65 + after.len() as u64 } else { 65 },
                "{after:?}"
            );
        }

        // A damaged log is an error: read as empty, it would hand out used commitments again.
        std::fs::write(&file, format!("{}\nnot a commitment\n", "ab".repeat(32))).unwrap();
        let damaged = PodleLog::open(&wallet).err().unwrap();
        assert!(damaged.contains("line 2"), "{damaged}");
        std::fs::write(&file, "AB".repeat(32)).unwrap();
        assert!(PodleLog::open(&wallet).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
