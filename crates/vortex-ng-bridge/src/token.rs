//! Operator tokens: the draft's `token` admission. A bridge's operator issues tokens out of band, each good for
//! a number of sessions; a client pays for a session by naming one in `open`.
//!
//! A token is 32 random bytes, written as 64 lower-case hex characters. The bridge never keeps a token, only its
//! SHA-256 and how many sessions it was issued for, one `<hash> <sessions>` line each in a tokens file ([`mint`]
//! adds to it). Each session a token pays for is spent in a log beside the file, `<tokens file>.spent`, one line
//! per session (the token's hash, the id of the `open` that spent it and that `open`'s date), synced to disk before
//! the bridge answers: a restart gives no session back, and a copy of an `open` that a relay hands the restarted
//! bridge spends nothing. [`mint`] makes the log with the file, and a bridge refuses a tokens file whose log is
//! missing, since a lost log would give back every session spent; it also refuses either file if anyone but its
//! owner may write it. One bridge uses a tokens file at a time: it holds a lock on the log while it runs. A tokens
//! file the running bridge cannot read as one accepts no token until it is fixed.
//!
//! A token is a bearer secret. It links every session it pays for at the bridge, and the operator knows whom they
//! gave it to: a client's sessions through a bridge that asks for tokens are linked there, to each other and maybe
//! to a person. A client that wants them apart uses a bridge that asks for work.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use vortex_ng_core::bitcoin::hashes::{Hash, sha256};
use vortex_ng_core::bitcoin::hex::{DisplayHex, FromHex};
use vortex_ng_core::tx::random_bytes;
use zeroize::Zeroizing;

/// A token's length as written: 32 bytes in lower-case hex.
pub const TOKEN_HEX: usize = 64;
/// The most sessions one token may be issued for.
pub const MAX_SESSIONS: u32 = 1_000_000;
/// A tokens file is never this large (about 900,000 tokens).
const MAX_BYTES: u64 = 64 * 1024 * 1024;
/// A line of the log is under this long; one longer is read in pieces this long, none of them a line.
const LOG_LINE_MAX: u64 = 256;

/// A token, as a client holds it. Its `Debug` does not show it.
#[derive(Clone, PartialEq, Eq)]
pub struct Token(Zeroizing<String>);

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(…)")
    }
}

impl Token {
    /// From its written form: 64 lower-case hex characters.
    pub fn parse(text: &str) -> Option<Token> {
        token_bytes(text).map(|_| Token(Zeroizing::new(text.to_string())))
    }

    /// Its written form, as `open` carries it.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The 32 bytes of a written token, if `text` is one.
fn token_bytes(text: &str) -> Option<Zeroizing<[u8; 32]>> {
    let lower_hex =
        text.len() == TOKEN_HEX && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    lower_hex
        .then(|| <[u8; 32]>::from_hex(text).ok().map(Zeroizing::new))
        .flatten()
}

/// What the bridge keeps of a token.
fn hash_of(bytes: &[u8; 32]) -> [u8; 32] {
    sha256::Hash::hash(bytes).to_byte_array()
}

/// The log of spent sessions beside the tokens file `path`, which must be its canonical path: every name of one
/// file gives one log, and so one lock.
fn log_path(canonical: &Path) -> PathBuf {
    let mut log = canonical.as_os_str().to_owned();
    log.push(".spent");
    PathBuf::from(log)
}

/// Sync the directory that holds `path`, so that a file made there survives a crash.
fn sync_dir(path: &Path) -> std::io::Result<()> {
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    File::open(dir)?.sync_all()
}

/// Refused unless `path` is a regular file, not a link, that only its owner may write.
fn owned_file(path: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(format!(
            "{}: others may write it (mode {:03o}); run `chmod 600 {}`",
            path.display(),
            meta.mode() & 0o777,
            path.display()
        ));
    }
    Ok(())
}

/// Make `count` new tokens, each good for `sessions` sessions, and add their hashes to the tokens file `path`
/// (made with its log, readable by its owner only, if there is none). The tokens themselves are returned, to hand
/// out, and kept nowhere. A running bridge takes them up at the next `open`.
pub fn mint(path: &Path, count: u32, sessions: u32) -> Result<Vec<Token>, String> {
    let shown = |e: std::io::Error| format!("{}: {e}", path.display());
    if count == 0 || sessions == 0 || sessions > MAX_SESSIONS {
        return Err(format!(
            "at least one token, each for 1 to {MAX_SESSIONS} sessions"
        ));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .open(path)
        .map_err(shown)?;
    // Against another `mint` on the same file; a bridge reading it meanwhile skips an unfinished last line.
    file.lock().map_err(shown)?;
    let canonical = std::fs::canonicalize(path).map_err(shown)?;
    owned_file(&canonical)?;
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(shown)?;
    // A last line without its newline was cut short by a crash before it was synced, so never handed out: it goes.
    let whole = text.rfind('\n').map_or(0, |end| end + 1);
    if whole < text.len() {
        file.set_len(whole as u64).map_err(shown)?;
        text.truncate(whole);
    }
    read_issued(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let log = log_path(&canonical);
    OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(&log)
        .map_err(|e| format!("{}: {e}", log.display()))?;
    owned_file(&log)?;
    let mut tokens = Vec::new();
    let mut lines = Zeroizing::new(String::new());
    for _ in 0..count {
        let bytes = Zeroizing::new(random_bytes::<32>());
        let written = Zeroizing::new(bytes.to_lower_hex_string());
        lines.push_str(&format!(
            "{} {sessions}\n",
            hash_of(&bytes).to_lower_hex_string()
        ));
        tokens.push(Token(written));
    }
    if (text.len() + lines.len()) as u64 > MAX_BYTES {
        return Err(format!("{}: too large to be a tokens file", path.display()));
    }
    file.write_all(lines.as_bytes()).map_err(shown)?;
    file.sync_all().map_err(shown)?;
    sync_dir(&canonical).map_err(shown)?;
    Ok(tokens)
}

/// The tokens a tokens file issues: hash and sessions, a hash named twice counting both. A last line without
/// its newline is still being written, and is left for the next reading.
fn read_issued(text: &str) -> Result<HashMap<[u8; 32], u64>, String> {
    let mut issued: HashMap<[u8; 32], u64> = HashMap::new();
    let complete = match text.rfind('\n') {
        Some(end) => &text[..=end],
        None => "",
    };
    for (number, line) in complete.lines().enumerate() {
        let parsed = line.split_once(' ').and_then(|(hash, sessions)| {
            let hash = <[u8; 32]>::from_hex(hash).ok()?;
            let sessions: u32 = sessions.parse().ok()?;
            (1..=MAX_SESSIONS)
                .contains(&sessions)
                .then_some((hash, sessions))
        });
        let Some((hash, sessions)) = parsed else {
            return Err(format!(
                "line {}: not `<sha-256 hex> <sessions>`",
                number + 1
            ));
        };
        *issued.entry(hash).or_default() += u64::from(sessions);
    }
    Ok(issued)
}

/// A line of the log: the token's hash, the `open`'s id and its date.
fn read_spend(line: &[u8]) -> Option<([u8; 32], [u8; 32], u64)> {
    let text = std::str::from_utf8(line.strip_suffix(b"\n")?).ok()?;
    let mut parts = text.split(' ');
    let (hash, open, dated) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    Some((
        <[u8; 32]>::from_hex(hash).ok()?,
        <[u8; 32]>::from_hex(open).ok()?,
        dated.parse().ok()?,
    ))
}

/// What identifies one version of a file: its inode, length, and modification and change times.
type Stamp = (u64, u64, i64, i64, i64, i64);

/// The tokens a bridge accepts, and what each has left.
#[derive(Debug)]
pub struct TokenBook {
    /// The tokens file's canonical path.
    path: PathBuf,
    issued: HashMap<[u8; 32], u64>,
    spent: HashMap<[u8; 32], u64>,
    /// The `open`s spent on, read from the log, dated at or after the time [`TokenBook::open`] was given.
    recent: Vec<([u8; 32], u64)>,
    /// The log, open for appending and locked while the book lives.
    log: File,
    /// The version of the tokens file last read, whether or not it could be read as one.
    stamp: Option<Stamp>,
    /// A write to the log failed: it may end in a broken line, so nothing more is spent until a restart.
    broken: bool,
}

impl TokenBook {
    /// The book of the tokens file `path` and its log, keeping for [`TokenBook::recent`] the `open`s spent on
    /// that are dated at or after `since`. An error when either file is missing or others may write it, when
    /// the tokens file cannot be read as one, or when another bridge holds the log.
    pub fn open(path: &Path, since: u64) -> Result<TokenBook, String> {
        let canonical =
            std::fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
        owned_file(&canonical)?;
        let log_path = log_path(&canonical);
        let shown = |p: &Path, e: std::io::Error| format!("{}: {e}", p.display());
        match std::fs::symlink_metadata(&log_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(format!(
                    "{}: missing: it holds the sessions spent, and without it every one would be given back; \
                     restore it, or start a new tokens file with `vortex-ng bridge tokens`",
                    log_path.display()
                ));
            }
            Err(e) => return Err(shown(&log_path, e)),
            Ok(_) => owned_file(&log_path)?,
        }
        let mut log = OpenOptions::new()
            .read(true)
            .append(true)
            .open(&log_path)
            .map_err(|e| shown(&log_path, e))?;
        match log.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(format!(
                    "{}: another bridge uses these tokens",
                    log_path.display()
                ));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(shown(&log_path, e)),
        }
        // One line per session ever paid: read as it goes, keeping a count per token.
        let mut spent: HashMap<[u8; 32], u64> = HashMap::new();
        let mut recent = Vec::new();
        let mut reader = BufReader::new(&log);
        let mut line = Vec::new();
        let mut ends_whole = true;
        loop {
            line.clear();
            let read = reader
                .by_ref()
                .take(LOG_LINE_MAX)
                .read_until(b'\n', &mut line)
                .map_err(|e| shown(&log_path, e))?;
            if read == 0 {
                break;
            }
            ends_whole = line.last() == Some(&b'\n');
            // A spend cut short by a crash was never answered: its line counts for nothing.
            if let Some((hash, open, dated)) = read_spend(&line) {
                *spent.entry(hash).or_default() += 1;
                if dated >= since {
                    recent.push((open, dated));
                }
            }
        }
        // The next spend starts on a line of its own.
        if !ends_whole {
            log.write_all(b"\n")
                .and_then(|()| log.sync_data())
                .map_err(|e| shown(&log_path, e))?;
        }
        let mut book = TokenBook {
            path: canonical,
            issued: HashMap::new(),
            spent,
            recent,
            log,
            stamp: None,
            broken: false,
        };
        book.reload()?;
        Ok(book)
    }

    /// The `open`s spent on that [`TokenBook::open`] kept, each id with its date, taken once.
    pub fn recent(&mut self) -> Vec<([u8; 32], u64)> {
        std::mem::take(&mut self.recent)
    }

    /// Read the tokens file again if it changed since it was last read. One that cannot be read as a tokens file
    /// issues nothing until it changes again: a token taken out of it must not stay good because another line is
    /// wrong. Each such change is said once, on stderr.
    fn reload(&mut self) -> Result<(), String> {
        let shown = |e: std::io::Error| format!("{}: {e}", self.path.display());
        let meta = match std::fs::symlink_metadata(&self.path) {
            Ok(meta) => meta,
            Err(e) => {
                let why = shown(e);
                if self.stamp.is_some() {
                    self.refuse_all(None, &why);
                }
                return Err(why);
            }
        };
        let stamp = (
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
        );
        if self.stamp == Some(stamp) {
            return Ok(());
        }
        let read = owned_file(&self.path).and_then(|()| {
            if meta.len() > MAX_BYTES {
                return Err(format!(
                    "{}: too large to be a tokens file",
                    self.path.display()
                ));
            }
            let text = std::fs::read_to_string(&self.path).map_err(shown)?;
            read_issued(&text).map_err(|e| format!("{}: {e}", self.path.display()))
        });
        match read {
            Ok(issued) => {
                self.issued = issued;
                self.stamp = Some(stamp);
                Ok(())
            }
            Err(why) => {
                if self.stamp.is_some() {
                    self.refuse_all(Some(stamp), &why);
                }
                Err(why)
            }
        }
    }

    /// Accept no token until the tokens file changes from `stamp`, and say why.
    fn refuse_all(&mut self, stamp: Option<Stamp>, why: &str) {
        self.issued.clear();
        self.stamp = stamp;
        eprintln!("vortex-ng bridge: {why}: no token is accepted until the tokens file is fixed");
    }

    /// How many sessions `presented` has left, as of when the tokens file was last read: none for anything that
    /// is not a token it issues.
    pub fn left(&self, presented: &str) -> u64 {
        let Some(bytes) = token_bytes(presented) else {
            return 0;
        };
        let hash = hash_of(&bytes);
        let issued = self.issued.get(&hash).copied().unwrap_or(0);
        issued.saturating_sub(self.spent.get(&hash).copied().unwrap_or(0))
    }

    /// Whether `presented` is a token with a session left, spending nothing. The tokens file is read again first
    /// if it changed since it was last read, so tokens minted or taken out while the bridge runs count from the
    /// next `open`.
    pub fn admits(&mut self, presented: &str) -> bool {
        if self.broken || token_bytes(presented).is_none() {
            return false;
        }
        let _ = self.reload();
        self.left(presented) > 0
    }

    /// Spend one session of `presented` on the `open` whose id is `open`, dated `dated`: on disk before returning
    /// `true`. `false`, spending nothing, for anything [`TokenBook::admits`] would refuse, or when the spend cannot
    /// be written.
    pub fn spend(&mut self, presented: &str, open: &[u8; 32], dated: u64) -> bool {
        if !self.admits(presented) {
            return false;
        }
        let Some(bytes) = token_bytes(presented) else {
            return false;
        };
        let hash = hash_of(&bytes);
        let line = format!(
            "{} {} {dated}\n",
            hash.to_lower_hex_string(),
            open.to_lower_hex_string()
        );
        if let Err(e) = self
            .log
            .write_all(line.as_bytes())
            .and_then(|()| self.log.sync_data())
        {
            self.broken = true;
            eprintln!(
                "vortex-ng bridge: {}.spent: {e}: no token is accepted until the bridge is restarted",
                self.path.display()
            );
            return false;
        }
        *self.spent.entry(hash).or_default() += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vortex-ng-tokens-{}-{:016x}",
            std::process::id(),
            vortex_ng_core::tx::random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// An `open` id, distinct for each `n`.
    fn open_id(n: u8) -> [u8; 32] {
        [n; 32]
    }

    #[test]
    fn a_token_is_written_as_lower_case_hex_and_never_shown() {
        let written = "ab".repeat(32);
        let token = Token::parse(&written).unwrap();
        assert_eq!(token.as_str(), written);
        assert_eq!(format!("{token:?}"), "Token(…)");
        for wrong in [
            "AB".repeat(32),
            "ab".repeat(31),
            "ab".repeat(33),
            format!("{}zz", "ab".repeat(31)),
        ] {
            assert!(Token::parse(&wrong).is_none(), "{wrong}");
        }
    }

    #[test]
    fn tokens_are_spent_session_by_session_and_stay_spent() {
        let dir = scratch();
        let path = dir.join("tokens");
        let log = dir.join("tokens.spent");
        let tokens = mint(&path, 2, 2).unwrap();
        let (a, b) = (
            tokens[0].as_str().to_string(),
            tokens[1].as_str().to_string(),
        );
        assert_ne!(a, b);
        // The file holds hashes only; it and its log are for their owner only.
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&a) && !text.contains(&b));
        assert_eq!(text.lines().count(), 2);
        assert_eq!((mode(&path), mode(&log)), (0o600, 0o600));

        let mut book = TokenBook::open(&path, 0).unwrap();
        assert!(book.recent().is_empty());
        assert_eq!(book.left(&a), 2);
        assert!(book.spend(&a, &open_id(1), 100) && book.spend(&a, &open_id(2), 200));
        assert!(!book.spend(&a, &open_id(3), 300), "two sessions only");
        assert_eq!(book.left(&b), 2);
        // Unknown tokens and other strings spend nothing.
        assert!(!book.spend(&"cd".repeat(32), &open_id(3), 300));
        assert!(!book.spend("pow", &open_id(3), 300));
        assert!(!book.spend(&a.to_uppercase(), &open_id(3), 300));

        // One bridge at a time, by whatever name the file is given.
        let refused = TokenBook::open(&path, 0).unwrap_err();
        assert!(refused.contains("another bridge"), "{refused}");
        let alias = dir.join("alias");
        std::os::unix::fs::symlink(&path, &alias).unwrap();
        let refused = TokenBook::open(&alias, 0).unwrap_err();
        assert!(refused.contains("another bridge"), "{refused}");
        drop(book);

        // A restart keeps what was spent, and the `open`s spent on from the time it is given.
        let mut book = TokenBook::open(&alias, 150).unwrap();
        assert_eq!(book.recent(), vec![(open_id(2), 200)]);
        assert_eq!(book.left(&a), 0);
        assert!(book.spend(&b, &open_id(4), 400));
        assert_eq!(book.left(&b), 1);

        // Tokens minted while the bridge runs count from their next use.
        let later = mint(&path, 1, 1).unwrap();
        assert!(book.spend(later[0].as_str(), &open_id(5), 500));
        assert!(!book.spend(later[0].as_str(), &open_id(6), 600));

        // Taking a token's line out revokes it, sessions left or not; taking the file away revokes them all.
        let revoked = mint(&path, 1, 5).unwrap();
        assert!(book.admits(revoked[0].as_str()));
        let gone = hash_of(&token_bytes(revoked[0].as_str()).unwrap()).to_lower_hex_string();
        let kept: String = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .filter(|line| !line.starts_with(&gone))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, &kept).unwrap();
        assert!(!book.admits(revoked[0].as_str()));
        assert!(book.admits(&b));
        let moved = dir.join("tokens.moved");
        std::fs::rename(&path, &moved).unwrap();
        assert!(!book.admits(&b) && !book.spend(&b, &open_id(7), 700));
        std::fs::rename(&moved, &path).unwrap();
        assert!(book.admits(&b));

        // A line that is not one stops every token, until it is fixed; so does a file others may write.
        std::fs::write(&path, format!("{kept}not a token line\n")).unwrap();
        assert!(!book.admits(&b));
        std::fs::write(&path, &kept).unwrap();
        assert!(book.admits(&b));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o620)).unwrap();
        assert!(!book.admits(&b));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(book.admits(&b));
        drop(book);

        // A spend cut short by a crash counts for nothing, and the next spend is a line of its own.
        let mut cut = std::fs::read_to_string(&log).unwrap();
        cut.push_str("0123");
        std::fs::write(&log, &cut).unwrap();
        let mut book = TokenBook::open(&path, 0).unwrap();
        assert_eq!(book.left(&b), 1);
        assert!(book.spend(&b, &open_id(8), 800));
        drop(book);
        let book = TokenBook::open(&path, 0).unwrap();
        assert_eq!(book.left(&b), 0);
        drop(book);

        // A tokens file that is not one, or that others may write, is refused at start; so is a missing log.
        std::fs::write(&path, "not a token line\n").unwrap();
        assert!(TokenBook::open(&path, 0).unwrap_err().contains("line 1"));
        std::fs::write(&path, &kept).unwrap();
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o622)).unwrap();
        assert!(
            TokenBook::open(&path, 0)
                .unwrap_err()
                .contains("others may write")
        );
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::rename(&log, dir.join("elsewhere")).unwrap();
        assert!(TokenBook::open(&path, 0).unwrap_err().contains("missing"));
        std::fs::rename(dir.join("elsewhere"), &log).unwrap();

        // A line still being written is left for later; `mint` drops one a crash cut short.
        let hash = hash_of(&token_bytes(&a).unwrap()).to_lower_hex_string();
        std::fs::write(&path, format!("{hash} 5\n{hash} 1")).unwrap();
        let book = TokenBook::open(&path, 0).unwrap();
        assert_eq!(
            book.left(&a),
            3,
            "5 issued, 2 spent; the unfinished line not yet"
        );
        drop(book);
        mint(&path, 1, 1).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.starts_with(&format!("{hash} 5\n")));
        assert_eq!(TokenBook::open(&path, 0).unwrap().left(&a), 3);

        assert!(mint(&path, 0, 1).is_err() && mint(&path, 1, 0).is_err());
        assert!(mint(&path, 1, MAX_SESSIONS + 1).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
