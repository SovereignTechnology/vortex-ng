//! Operator tokens: the draft's `token` admission. A bridge's operator issues tokens out of band, each good for
//! a number of sessions; a client pays for a session by naming one in `open`.
//!
//! A token is 32 random bytes, written as 64 lower-case hex characters. The bridge never keeps a token, only its
//! SHA-256 and how many sessions it was issued for, one `<hash> <sessions>` line each in a tokens file ([`mint`]
//! adds to it). A session being opened holds one of its token's sessions ([`TokenBook::reserve`]); once the bridge
//! has reached the directory, it is spent in a log beside the file, `<tokens file>.spent`, one line per session
//! (the token's hash, the id of the `open` that spent it and that `open`'s date), synced to disk before the bridge
//! says the session is open ([`TokenBook::charge`]). A session that does not open gives it back, and one charged
//! whose `opened` surely reached no relay is given back with a line of its own, `<hash> <open id> <date> refund`
//! ([`TokenBook::refund`]). A spend whose sync fails is cut from the log again. A restart gives no spent session
//! back, and a copy of an `open` that a relay hands the restarted bridge spends nothing: a bridge stopped between
//! a spend and its `opened` keeps the spend, at most one per session opening at that moment.
//! [`mint`] makes the log with a new tokens file, and neither it nor a bridge goes on without the log once the file
//! issues tokens, since a lost log would give back every session spent. Either file is refused if anyone but its
//! owner may write it, if it belongs to a user other than the bridge's or root, if it has another name (a hard
//! link), or if a directory above it could be changed by someone else; each is checked through the descriptor
//! read, so a file swapped in after a check is not used. These checks see the files as they are now: a log that
//! others could write at any time may have been opened by them then, and putting its mode right does not take
//! that back, and neither does copying a backup over it in place (an open descriptor writes the new contents as
//! well as the old). Treat such a log as changed: with the bridge stopped, restore a copy made before into a new
//! file only you can read and write, in the same directory, and rename it over the log; or start a new tokens file.
//!
//! The spends, refunds and their syncs happen on the bridge's one task, between frames: a disk that stalls stalls
//! a bridge that asks for tokens, which could not answer rightly without its log anyway. A refund the log does not
//! take at once is kept and written at a later look; a restart before that leaves that session spent. A tokens
//! file that is settling, or that cannot be read, is read again at most every [`REREAD_EVERY`]. One bridge uses a tokens file at a time: it holds
//! a lock on the log while it runs; stop it before moving, replacing or restoring the log, since a log put in its
//! place while it runs makes it accept no token until it is restarted. A tokens file the running bridge cannot
//! read as one accepts no token until it is fixed.
//!
//! A token is a bearer secret. It links every session it pays for at the bridge, and the operator knows whom they
//! gave it to: a client's sessions through a bridge that asks for tokens are linked there, to each other and maybe
//! to a person. A client that wants them apart uses a bridge that asks for work.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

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

/// Refused unless `path` is a regular file, not a link, with no other name, that only its owner may write. A
/// second name (a hard link) would give the file a second log, and so a second bridge.
fn owned_file(path: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    owned_meta(path, &meta)?;
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => trusted_dirs(dir),
        _ => Ok(()),
    }
}

/// Whether `uid` may own a tokens file, its log or a directory above them: the bridge's own user, or root.
fn trusted_owner(uid: u32) -> bool {
    uid == 0 || uid == rustix::process::geteuid().as_raw()
}

/// Refuse a place someone else could change: `dir` and every directory above it must belong to this user or
/// root, and none may be writable by others unless it is sticky (where only an entry's owner may move it).
/// Otherwise a file checked here could be swapped for another before it is opened. `dir` is canonical.
fn trusted_dirs(dir: &Path) -> Result<(), String> {
    for dir in dir.ancestors().filter(|dir| !dir.as_os_str().is_empty()) {
        let meta = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        if !meta.file_type().is_dir() {
            return Err(format!("{}: not a directory", dir.display()));
        }
        if !trusted_owner(meta.uid()) {
            return Err(format!(
                "{}: belongs to another user (uid {}): tokens must sit where only you or root can change them",
                dir.display(),
                meta.uid()
            ));
        }
        if meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0 {
            return Err(format!(
                "{}: others may change what is in it (mode {:03o}); run `chmod go-w {}`",
                dir.display(),
                meta.mode() & 0o777,
                dir.display()
            ));
        }
    }
    Ok(())
}

/// [`owned_file`]'s checks, on what is already known of the file at `path`.
fn owned_meta(path: &Path, meta: &std::fs::Metadata) -> Result<(), String> {
    if !meta.file_type().is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    if meta.nlink() != 1 {
        return Err(format!(
            "{}: has {} names (hard links); give it one",
            path.display(),
            meta.nlink()
        ));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(format!(
            "{}: others may write it (mode {:03o}); run `chmod 600 {}`",
            path.display(),
            meta.mode() & 0o777,
            path.display()
        ));
    }
    if !trusted_owner(meta.uid()) {
        return Err(format!(
            "{}: belongs to another user (uid {}); it must be yours or root's",
            path.display(),
            meta.uid()
        ));
    }
    Ok(())
}

/// Whether `tail`, the end of a tokens file after its last newline, is what a crash leaves of a line being added:
/// the start of `<sha-256 hex> <sessions>`.
fn unfinished_line(tail: &str) -> bool {
    let lower_hex = |text: &str| text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    match tail.split_once(' ') {
        None => tail.len() <= TOKEN_HEX && lower_hex(tail),
        Some((hash, sessions)) => {
            hash.len() == TOKEN_HEX
                && lower_hex(hash)
                && sessions.len() <= MAX_SESSIONS.to_string().len()
                && sessions.bytes().all(|b| b.is_ascii_digit())
        }
    }
}

/// Make `count` new tokens, each good for `sessions` sessions, and add their hashes to the tokens file `path`
/// (made with its log, readable by its owner only, if there is none). The tokens themselves are returned, to hand
/// out, and kept nowhere. A running bridge takes them up at the next `open`. Nothing is changed for a file that
/// does not read as a tokens file, or that issues tokens and has lost its log.
pub fn mint(path: &Path, count: u32, sessions: u32) -> Result<Vec<Token>, String> {
    let shown = |e: std::io::Error| format!("{}: {e}", path.display());
    if count == 0 || sessions == 0 || sessions > MAX_SESSIONS {
        return Err(format!(
            "at least one token, each for 1 to {MAX_SESSIONS} sessions"
        ));
    }
    // Nothing is made in a place someone else could change.
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let place = std::fs::canonicalize(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    trusted_dirs(&place)?;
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
    if file.metadata().map_err(shown)?.len() > MAX_BYTES {
        return Err(format!("{}: too large to be a tokens file", path.display()));
    }
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(shown)?;
    let issued = read_issued(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let whole = text.rfind('\n').map_or(0, |end| end + 1);
    if !unfinished_line(&text[whole..]) {
        return Err(format!(
            "{}: ends in a line that is not a token's (`<sha-256 hex> <sessions>`) and has no newline: not changed",
            path.display()
        ));
    }
    let log = log_path(&canonical);
    match std::fs::symlink_metadata(&log) {
        Ok(_) => owned_file(&log)?,
        // A new tokens file gets its log; one that issues tokens never gets a new, empty one.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && issued.is_empty() => {
            OpenOptions::new()
                .append(true)
                .create_new(true)
                .mode(0o600)
                .open(&log)
                .map_err(|e| format!("{}: {e}", log.display()))?;
            owned_file(&log)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!(
                "{}: missing, while {} issues tokens: it holds the sessions they spent, and a new one would give \
                 every one back; restore it, or start a new tokens file. Nothing was changed",
                log.display(),
                path.display()
            ));
        }
        Err(e) => return Err(format!("{}: {e}", log.display())),
    }
    // A last line without its newline was cut short by a crash before it was synced, so never handed out: it goes.
    if whole < text.len() {
        file.set_len(whole as u64).map_err(shown)?;
        text.truncate(whole);
    }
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
    // They count only if this is still the file a bridge reads by that name: one put in its place meanwhile (to
    // revoke tokens, say) does not have them.
    let written = file.metadata().map_err(shown)?;
    let named = std::fs::metadata(&canonical).map_err(shown)?;
    if (written.dev(), written.ino()) != (named.dev(), named.ino()) {
        return Err(format!(
            "{}: replaced while these tokens were minted, so they were not issued: mint them again",
            path.display()
        ));
    }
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

/// The word that ends a line of the log giving a session back.
const REFUND: &str = "refund";

/// A line of the log: the token's hash, the `open`'s id and its date, and whether it gives that session back.
fn read_spend(line: &[u8]) -> Option<([u8; 32], [u8; 32], u64, bool)> {
    let text = std::str::from_utf8(line.strip_suffix(b"\n")?).ok()?;
    let mut parts = text.split(' ');
    let (hash, open, dated) = (parts.next()?, parts.next()?, parts.next()?);
    let refund = match parts.next() {
        None => false,
        Some(REFUND) => true,
        Some(_) => return None,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((
        <[u8; 32]>::from_hex(hash).ok()?,
        <[u8; 32]>::from_hex(open).ok()?,
        dated.parse().ok()?,
        refund,
    ))
}

/// What identifies one version of a file: its device and inode, length, modification and change times, mode and
/// owner.
type Stamp = (u64, u64, u64, i64, i64, i64, i64, u32, u32);

/// For how long after a change the tokens file is read again at every look, whatever its stamp: file times are
/// kept coarsely, so a change made in the same tick as a read leaves the stamp as it was.
const SETTLE_SECONDS: i64 = 2;

/// How often a tokens file whose stamp did not change is read again while it settles or cannot be read: anyone who
/// reaches the bridge can make it look, so the looks that read are bounded.
const REREAD_EVERY: std::time::Duration = std::time::Duration::from_millis(100);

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
    /// Sessions held for sessions being opened, per token: not spent yet, but not to be had either.
    reserved: HashMap<[u8; 32], u64>,
    /// The version of the tokens file last read, whether or not it could be read as one.
    stamp: Option<Stamp>,
    /// That version was older than [`SETTLE_SECONDS`] when read: a stamp unchanged since means the file is.
    settled: bool,
    /// That version could not be read as a tokens file (and it was said).
    failed: bool,
    /// When the tokens file was last read: one settling or that could not be read is read again at most every
    /// [`REREAD_EVERY`], however many `open`s come.
    read_at: Option<std::time::Instant>,
    /// A write to the log failed and could not be taken back, or the log was moved or replaced: nothing more is
    /// spent until a restart.
    broken: bool,
    /// The log failed its checks at the last look (others may write it, or it has another name): said once.
    log_unfit: bool,
    /// Sessions owed back whose `refund` line the log did not take yet, oldest first: written at the next look
    /// that finds the log fit, and lost only with the bridge.
    owed: Vec<Spent>,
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
        let checked = match std::fs::symlink_metadata(&log_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(format!(
                    "{}: missing: it holds the sessions spent, and without it every one would be given back; \
                     restore it, or start a new tokens file with `vortex-ng bridge tokens`",
                    log_path.display()
                ));
            }
            Err(e) => return Err(shown(&log_path, e)),
            Ok(meta) => meta,
        };
        owned_meta(&log_path, &checked)?;
        let log = OpenOptions::new()
            .read(true)
            .append(true)
            .open(&log_path)
            .map_err(|e| shown(&log_path, e))?;
        // What was opened must be the file checked before, and still its name's, and still pass: a name changed
        // in between (another file or a link put in its place) is not read, locked or cut.
        let opened = log.metadata().map_err(|e| shown(&log_path, e))?;
        owned_meta(&log_path, &opened)?;
        let named = std::fs::symlink_metadata(&log_path).map_err(|e| shown(&log_path, e))?;
        let id = |meta: &std::fs::Metadata| (meta.dev(), meta.ino());
        if id(&opened) != id(&checked) || id(&opened) != id(&named) {
            return Err(format!(
                "{}: changed while it was opened: not used",
                log_path.display()
            ));
        }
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
        // How far the log was read, and up to where its lines are whole.
        let (mut read_to, mut whole_to) = (0u64, 0u64);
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
            read_to += read as u64;
            if line.last() == Some(&b'\n') {
                whole_to = read_to;
            }
            // A spend cut short by a crash was never answered: its line counts for nothing.
            if let Some((hash, open, dated, refund)) = read_spend(&line) {
                let count = spent.entry(hash).or_default();
                *count = if refund {
                    count.saturating_sub(1)
                } else {
                    *count + 1
                };
                if dated >= since {
                    recent.push((open, dated));
                }
            }
        }
        // A spend cut short goes, so that no later reading takes it for whole, and the next starts a line.
        if whole_to < read_to {
            log.set_len(whole_to)
                .and_then(|()| log.sync_data())
                .map_err(|e| shown(&log_path, e))?;
        }
        let mut book = TokenBook {
            path: canonical,
            issued: HashMap::new(),
            spent,
            recent,
            log,
            reserved: HashMap::new(),
            stamp: None,
            settled: false,
            failed: false,
            read_at: None,
            broken: false,
            log_unfit: false,
            owed: Vec::new(),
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
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
            meta.mode(),
            meta.uid(),
        );
        let changed = self.stamp != Some(stamp);
        // The directories are looked at every time, not only when the file changes: one made writable by others
        // stops every token, and putting it right lets them back. A version that could not be read is read again
        // at every look, so that a fix to it or around it counts at once.
        let place = self.path.parent().map_or(Ok(()), trusted_dirs);
        let lately = self.read_at.is_some_and(|at| at.elapsed() < REREAD_EVERY);
        // Unchanged, and either settled and read as a tokens file, or read too lately to read again yet.
        if place.is_ok() && !changed && (lately || (self.settled && !self.failed)) {
            return Ok(());
        }
        self.read_at = Some(std::time::Instant::now());
        let read = place.and_then(|()| owned_file(&self.path)).and_then(|()| {
            // Read what was checked, through the descriptor: a file swapped in after the check is not read.
            let file = File::open(&self.path).map_err(shown)?;
            let opened = file.metadata().map_err(shown)?;
            owned_meta(&self.path, &opened)?;
            if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
                return Err(format!(
                    "{}: changed while it was read",
                    self.path.display()
                ));
            }
            if opened.len() > MAX_BYTES {
                return Err(format!(
                    "{}: too large to be a tokens file",
                    self.path.display()
                ));
            }
            let mut text = String::new();
            file.take(MAX_BYTES + 1)
                .read_to_string(&mut text)
                .map_err(shown)?;
            read_issued(&text).map_err(|e| format!("{}: {e}", self.path.display()))
        });
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| {
                i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
            });
        self.settled = now.saturating_sub(meta.mtime().max(meta.ctime())) >= SETTLE_SECONDS;
        match read {
            Ok(issued) => {
                self.issued = issued;
                self.stamp = Some(stamp);
                self.failed = false;
                Ok(())
            }
            Err(why) => {
                // Said once for each version that cannot be read.
                if self.stamp.is_some() && (changed || !self.failed) {
                    self.refuse_all(Some(stamp), &why);
                }
                self.failed = true;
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
    /// is not a token it issues. A session reserved is not left.
    pub fn left(&self, presented: &str) -> u64 {
        let Some(bytes) = token_bytes(presented) else {
            return 0;
        };
        let hash = hash_of(&bytes);
        self.unspent(&hash)
            .saturating_sub(self.reserved.get(&hash).copied().unwrap_or(0))
    }

    /// Sessions issued to the token whose hash is `hash` and not spent, reserved ones included.
    fn unspent(&self, hash: &[u8; 32]) -> u64 {
        let issued = self.issued.get(hash).copied().unwrap_or(0);
        issued.saturating_sub(self.spent.get(hash).copied().unwrap_or(0))
    }

    /// Whether `presented` is a token with a session left, spending nothing. The tokens file is read again first
    /// if it changed since it was last read, so tokens minted or taken out while the bridge runs count from the
    /// next `open`.
    pub fn admits(&mut self, presented: &str) -> bool {
        if self.broken || token_bytes(presented).is_none() {
            return false;
        }
        let _ = self.reload();
        if !self.log_in_place() {
            return false;
        }
        self.pay_owed();
        !self.broken && self.left(presented) > 0
    }

    /// Whether the log's name still names the file this book holds locked, and that file still passes the checks
    /// it passed at the start. A log moved, replaced or restored while the bridge runs would take its spends apart
    /// from the ones written here: the bridge accepts no token until it is restarted. One that others may write, or
    /// that has another name, takes no spend until that is put right. Each is said once.
    fn log_in_place(&mut self) -> bool {
        if self.broken {
            return false;
        }
        let log = log_path(&self.path);
        // Only a log shown to be another file stops every token for good; one that cannot be looked at now is
        // refused until it can.
        let fit = match (self.log.metadata(), std::fs::symlink_metadata(&log)) {
            (Ok(held), Ok(named)) if (held.dev(), held.ino()) != (named.dev(), named.ino()) => {
                self.broken = true;
                eprintln!(
                    "vortex-ng bridge: {}: moved or replaced while the bridge ran: no token is accepted until the \
                     bridge is restarted",
                    log.display()
                );
                return false;
            }
            (Ok(held), Ok(_)) => owned_meta(&log, &held),
            (Err(e), _) | (_, Err(e)) => Err(format!("{}: {e}", log.display())),
        };
        match fit {
            Ok(()) => {
                self.log_unfit = false;
                true
            }
            Err(why) => {
                if !self.log_unfit {
                    eprintln!(
                        "vortex-ng bridge: {why}: no token is accepted until it is put right"
                    );
                }
                self.log_unfit = true;
                false
            }
        }
    }

    /// Append `line` to the log and sync it; `false` if it is not there. A line written but not known to be on
    /// disk would count after a restart for something never answered, so it is taken back: the log is then as it
    /// was, and later spends and refunds go on. Only a line that cannot be taken back stops every token until a
    /// restart, since the log may then end in it.
    fn write_log(&mut self, line: &str) -> bool {
        if !self.log_in_place() {
            return false;
        }
        let shown = format!("{}.spent", self.path.display());
        let before = match self.log.metadata() {
            Ok(meta) => meta.len(),
            Err(e) => {
                eprintln!("vortex-ng bridge: {shown}: {e}: nothing written");
                return false;
            }
        };
        let Err(e) = self
            .log
            .write_all(line.as_bytes())
            .and_then(|()| self.log.sync_data())
        else {
            return true;
        };
        match self.log.set_len(before).and_then(|()| self.log.sync_data()) {
            Ok(()) => {
                eprintln!("vortex-ng bridge: {shown}: {e}: taken back, so it counts for nothing")
            }
            Err(also) => {
                self.broken = true;
                eprintln!(
                    "vortex-ng bridge: {shown}: {e}; the line could not be taken back: {also}: no token is \
                     accepted until the bridge is restarted"
                );
            }
        }
        false
    }

    /// The hash of `presented`, if it is a token with a session left ([`TokenBook::admits`]): what tells its
    /// `open`s apart from other tokens' without keeping the token.
    pub fn holder(&mut self, presented: &str) -> Option<[u8; 32]> {
        if !self.admits(presented) {
            return None;
        }
        token_bytes(presented).map(|bytes| hash_of(&bytes))
    }

    /// Hold one session of `presented` for a session being opened, if it has one left ([`TokenBook::admits`]).
    /// Nothing is written: until [`TokenBook::charge`], a restart gives it back.
    pub fn reserve(&mut self, presented: &str) -> Option<Held> {
        let hash = self.holder(presented)?;
        *self.reserved.entry(hash).or_default() += 1;
        Some(Held(hash))
    }

    /// Give back the session `held`: the session it was held for did not open.
    pub fn release(&mut self, held: Held) {
        if let Some(count) = self.reserved.get_mut(&held.0) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.reserved.remove(&held.0);
            }
        }
    }

    /// Spend the session `held` on the `open` whose id is `open`, dated `dated`: on disk before returning what was
    /// spent. `None`, giving it back, when the token was taken out of the tokens file since it was held, or when
    /// the spend cannot be written.
    pub fn charge(&mut self, held: Held, open: &[u8; 32], dated: u64) -> Option<Spent> {
        let hash = held.0;
        self.release(held);
        let _ = self.reload();
        if self.broken || self.unspent(&hash) == 0 {
            return None;
        }
        let line = format!(
            "{} {} {dated}\n",
            hash.to_lower_hex_string(),
            open.to_lower_hex_string()
        );
        if !self.write_log(&line) {
            return None;
        }
        *self.spent.entry(hash).or_default() += 1;
        Some(Spent {
            hash,
            open: *open,
            dated,
        })
    }

    /// Give back the session `spent`: the client was surely never told it was open. On disk before returning
    /// `true`; the `open` it was spent on still spends nothing again.
    /// A refund the log does not take now (a write that failed and was taken back, or a log that fails its checks)
    /// is kept and written at a later look ([`TokenBook::retry`]); `true` once nothing is owed.
    pub fn refund(&mut self, spent: Spent) -> bool {
        self.owed.push(spent);
        self.pay_owed();
        self.owed.is_empty()
    }

    /// Write what is owed back, if the log takes it now.
    pub fn retry(&mut self) {
        if !self.owed.is_empty() && self.log_in_place() {
            self.pay_owed();
        }
    }

    /// Write the `refund` lines owed, oldest first, until one is not taken.
    fn pay_owed(&mut self) {
        while let Some(spent) = self.owed.first() {
            let line = format!(
                "{} {} {} {REFUND}\n",
                spent.hash.to_lower_hex_string(),
                spent.open.to_lower_hex_string(),
                spent.dated
            );
            if !self.write_log(&line) {
                return;
            }
            let paid = self.owed.remove(0);
            if let Some(count) = self.spent.get_mut(&paid.hash) {
                *count = count.saturating_sub(1);
            }
        }
    }

    /// Hold and spend a session of `presented` at once, for a session that opens as soon as it is paid for.
    pub fn spend(&mut self, presented: &str, open: &[u8; 32], dated: u64) -> bool {
        self.reserve(presented)
            .and_then(|held| self.charge(held, open, dated))
            .is_some()
    }
}

/// One session of a token, spent on disk by [`TokenBook::charge`], that [`TokenBook::refund`] may give back.
/// Neither copied nor cloned, so it is given back at most once.
#[derive(Debug, PartialEq, Eq)]
pub struct Spent {
    hash: [u8; 32],
    open: [u8; 32],
    dated: u64,
}

/// One session of a token, held by [`TokenBook::reserve`] until [`TokenBook::charge`] spends it or
/// [`TokenBook::release`] gives it back. Neither copied nor cloned, so it is settled once.
#[derive(Debug, PartialEq, Eq)]
pub struct Held([u8; 32]);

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

        // A spend cut short by a crash counts for nothing, even one cut just before its newline, at this start or
        // any later one; and the next spend is a line of its own.
        let whole = std::fs::read_to_string(&log).unwrap();
        let b_hash = hash_of(&token_bytes(&b).unwrap()).to_lower_hex_string();
        for cut in [
            "0123".to_string(),
            format!("{b_hash} {} 850", open_id(9).to_lower_hex_string()),
        ] {
            std::fs::write(&log, format!("{whole}{cut}")).unwrap();
            assert_eq!(TokenBook::open(&path, 0).unwrap().left(&b), 1);
            assert_eq!(std::fs::read_to_string(&log).unwrap(), whole);
            assert_eq!(TokenBook::open(&path, 0).unwrap().left(&b), 1);
        }
        let mut book = TokenBook::open(&path, 0).unwrap();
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
        // So are both, and minting, in a directory others may change: they could swap either file for another.
        // A sticky one, where only an entry's owner may move it, is not refused.
        let mode =
            |bits| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(bits)).unwrap();
        mode(0o777);
        assert!(
            TokenBook::open(&path, 0)
                .unwrap_err()
                .contains("others may change what is in it")
        );
        assert!(
            mint(&path, 1, 1)
                .unwrap_err()
                .contains("others may change what is in it")
        );
        mode(0o1777);
        drop(TokenBook::open(&path, 0).unwrap());
        mode(0o700);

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

        // While a bridge runs, a log others may write or that has a second name, and a directory others may
        // change, stop every token until they are put right, with neither file touched. Past the time a fresh
        // change is read again anyway, so that only these checks can tell.
        let mut book = TokenBook::open(&path, 0).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(
            SETTLE_SECONDS.unsigned_abs() + 1,
        ));
        assert!(book.admits(&a));
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o622)).unwrap();
        assert!(!book.admits(&a) && !book.spend(&a, &open_id(10), 1000));
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(book.admits(&a));
        let second = dir.join("second");
        std::fs::hard_link(&log, &second).unwrap();
        assert!(!book.admits(&a));
        std::fs::remove_file(&second).unwrap();
        assert!(book.admits(&a));
        mode(0o777);
        assert!(!book.admits(&a));
        mode(0o700);
        // Read again at most every REREAD_EVERY, however many look.
        std::thread::sleep(REREAD_EVERY);
        assert!(book.admits(&a) && book.spend(&a, &open_id(10), 1000));
        assert_eq!(book.left(&a), 2);
        drop(book);

        assert!(mint(&path, 0, 1).is_err() && mint(&path, 1, 0).is_err());
        assert!(mint(&path, 1, MAX_SESSIONS + 1).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_session_is_held_while_it_opens_and_spent_only_once_it_does() {
        let dir = scratch();
        let path = dir.join("tokens");
        let token = mint(&path, 1, 2).unwrap().remove(0);
        let a = token.as_str();
        let mut book = TokenBook::open(&path, 0).unwrap();
        let first = book.reserve(a).unwrap();
        let second = book.reserve(a).unwrap();
        assert_eq!(book.left(a), 0);
        assert!(
            book.reserve(a).is_none() && !book.admits(a),
            "both sessions held"
        );
        // A session that does not open gives its hold back; one that opens is spent, on disk.
        book.release(first);
        assert_eq!(book.left(a), 1);
        let spent = book.charge(second, &open_id(1), 100).unwrap();
        assert_eq!(book.left(a), 1);
        // A session spent on whose `opened` surely went nowhere is given back, on disk; its `open` is still kept,
        // so a copy of it spends nothing. A log that does not take the refund now (here, one with a second name)
        // owes it, and the next look that finds the log fit writes it.
        let link = dir.join("link");
        std::fs::hard_link(dir.join("tokens.spent"), &link).unwrap();
        assert!(!book.refund(spent));
        book.retry();
        assert_eq!(book.left(a), 1);
        std::fs::remove_file(&link).unwrap();
        book.retry();
        assert_eq!(book.left(a), 2);
        drop(book);
        let mut book = TokenBook::open(&path, 0).unwrap();
        assert_eq!(book.left(a), 2);
        assert_eq!(book.recent(), vec![(open_id(1), 100), (open_id(1), 100)]);
        assert!(book.spend(a, &open_id(3), 300));
        drop(book);
        let mut book = TokenBook::open(&path, 0).unwrap();
        assert_eq!(book.left(a), 1);
        // A hold not charged when the bridge stops is not spent.
        let _held = book.reserve(a).unwrap();
        drop(book);
        let mut book = TokenBook::open(&path, 0).unwrap();
        assert_eq!(book.left(a), 1);
        // A token taken out of the file while its session was held is not charged.
        let held = book.reserve(a).unwrap();
        let issued = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, "").unwrap();
        assert!(book.charge(held, &open_id(2), 200).is_none());
        std::fs::write(&path, &issued).unwrap();
        assert!(book.admits(a));
        // A log put in the place of the one the bridge holds, even a copy of it, stops every token until a restart.
        let log = dir.join("tokens.spent");
        let copy = dir.join("copy");
        std::fs::copy(&log, &copy).unwrap();
        std::fs::rename(&copy, &log).unwrap();
        assert!(!book.admits(a) && !book.spend(a, &open_id(4), 400));
        drop(book);
        let mut book = TokenBook::open(&path, 0).unwrap();
        assert!(book.admits(a));
        drop(book);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn mint_changes_nothing_it_cannot_add_to_safely() {
        let dir = scratch();
        let path = dir.join("tokens");
        let log = dir.join("tokens.spent");
        mint(&path, 1, 1).unwrap();
        let before = std::fs::read_to_string(&path).unwrap();
        // A tokens file that issues tokens and lost its log gets no new, empty one.
        std::fs::rename(&log, dir.join("lost")).unwrap();
        let refused = mint(&path, 1, 1).unwrap_err();
        assert!(refused.contains("missing"), "{refused}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        assert!(!log.exists());
        std::fs::rename(dir.join("lost"), &log).unwrap();
        // A last line that a crash could not have left, such as a key with no newline, is not cut off.
        for tail in [
            "nsec1qqqq",
            "ABCD",
            &format!("{} 1x", "ab".repeat(32)),
            "abcd 1",
        ] {
            std::fs::write(&path, format!("{before}{tail}")).unwrap();
            let refused = mint(&path, 1, 1).unwrap_err();
            assert!(refused.contains("not changed"), "{tail}: {refused}");
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                format!("{before}{tail}")
            );
        }
        std::fs::write(&path, &before).unwrap();
        // A second name for either file would give a second bridge: both are refused while it has one.
        for file in [&path, &log] {
            let second = dir.join("second");
            std::fs::hard_link(file, &second).unwrap();
            let refused = mint(&path, 1, 1).unwrap_err();
            assert!(refused.contains("hard links"), "{refused}");
            let refused = TokenBook::open(&path, 0).unwrap_err();
            assert!(refused.contains("hard links"), "{refused}");
            std::fs::remove_file(&second).unwrap();
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        mint(&path, 1, 1).unwrap();
        TokenBook::open(&path, 0).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
