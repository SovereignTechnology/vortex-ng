//! The small files kept beside a wallet file (`<wallet>.claims`, `.avoid`, `.commitments`, `.funding-<txid>.hex`),
//! opened without following a symbolic link someone put in their place, and replaced whole.

use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown};
use std::path::{Path, PathBuf};

use rustix::fs::{Access, CWD, OFlags, RenameFlags, access, renameat_with, syncfs};
use rustix::io::Errno;
use rustix::process::geteuid;
use vortex_ng_core::tx::random_u64;

/// Times [`lock_plain`] opens a file that others keep replacing.
const LOCK_TRIES: usize = 1000;
/// Links that are followed to a wallet file. Linux itself follows no more.
const MOST_LINKS: usize = 40;

fn refused() -> io::Error {
    io::Error::other("not a plain file (a symbolic link is not followed)")
}

fn same_file(one: &Metadata, other: &Metadata) -> bool {
    one.dev() == other.dev() && one.ino() == other.ino()
}

/// Open `path` with `options` (owner-only when it creates the file), and make sure the file opened is the plain
/// file named `path`. A symbolic link at `path` is refused before anything is read or written: the open does not
/// follow one (`O_NOFOLLOW`, so it creates nothing at a link's target either), and the open's descriptor and the
/// name must be the same plain file afterwards. Someone who can rename files into the wallet's directory can still
/// put another plain file there; that is outside what this guards against.
pub fn open_plain(path: &Path, options: &mut OpenOptions) -> io::Result<File> {
    let file = open_nofollow(path, options)?;
    if !same_file(&file.metadata()?, &named_plain(path)?) {
        return Err(refused());
    }
    Ok(file)
}

/// [`open_plain`], and lock the file: with `write` for this process alone, and without for reading only, together
/// with others that read it. (On NFS a file must be open for writing to be locked for one process alone.) For a file
/// that [`replace`] rewrites: whoever held the lock may have put a new file at `path` meanwhile, so the lock counts
/// only when it is on the file `path` names; otherwise the new one is opened and locked in turn.
pub fn lock_plain(path: &Path, write: bool) -> io::Result<File> {
    for _ in 0..LOCK_TRIES {
        let file = open_nofollow(path, OpenOptions::new().read(true).write(write))?;
        if write {
            file.lock()?;
        } else {
            file.lock_shared()?;
        }
        if same_file(&file.metadata()?, &named_plain(path)?) {
            return Ok(file);
        }
    }
    Err(io::Error::other("others keep replacing it"))
}

/// What `path` names now: a plain file, or an error.
fn named_plain(path: &Path) -> io::Result<Metadata> {
    let named = std::fs::symlink_metadata(path)?;
    if named.is_file() {
        Ok(named)
    } else {
        Err(refused())
    }
}

fn open_nofollow(path: &Path, options: &mut OpenOptions) -> io::Result<File> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && !meta.is_file()
    {
        return Err(refused());
    }
    let nofollow = i32::try_from(OFlags::NOFOLLOW.bits()).map_err(|_| refused())?;
    let file = options.mode(0o600).custom_flags(nofollow).open(path)?;
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(refused())
    }
}

/// Give `file`, which is to take `path`'s place, to the user the file there belongs to. One command run as root
/// would otherwise leave the wallet's own user with a file it cannot open.
fn keep_owner(file: &File, path: &Path) -> io::Result<()> {
    let old = match std::fs::symlink_metadata(path) {
        Ok(old) => old,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if old.uid() == file.metadata()?.uid() {
        return Ok(());
    }
    fchown(file, Some(old.uid()), Some(old.gid()))
}

/// Where the file beside the wallet file `wallet` whose name ends in `suffix` is: beside the wallet itself, also when
/// `wallet` is a link to it. All commands on one wallet have to find the same files, by whatever name each was given
/// it: what one of them wrote where the others do not look would be lost on them. So one that lies beside the link, or
/// beside another one that it leads through, is an error: earlier versions made it there.
pub fn beside(wallet: &Path, suffix: &str) -> Result<PathBuf, String> {
    let named = |wallet: &Path| {
        let mut path = wallet.as_os_str().to_owned();
        path.push(suffix);
        PathBuf::from(path)
    };
    let given = named(wallet);
    if !std::fs::symlink_metadata(wallet).is_ok_and(|meta| meta.is_symlink()) {
        return Ok(given);
    }
    let itself = std::fs::canonicalize(wallet).map_err(|e| format!("{}: {e}", wallet.display()))?;
    let path = named(&itself);
    let mut link = wallet.to_owned();
    for _ in 0..=MOST_LINKS {
        let next = match std::fs::read_link(&link) {
            // Not a link: this is the wallet.
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => return Ok(path),
            next => next.map_err(|e| format!("{}: {e}", link.display()))?,
        };
        let made = named(&link);
        match std::fs::symlink_metadata(&made) {
            // No file has a name that is too long, either.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidFilename
                ) => {}
            Err(e) => return Err(format!("{}: {e}", made.display())),
            Ok(_) => {
                return Err(format!(
                    "{} lies beside a link to the wallet, and is only read beside the wallet itself: move it to {}, or \
                     add its lines to that file if there is one",
                    made.display(),
                    path.display()
                ));
            }
        }
        link = directory(&link).join(next);
    }
    Err(format!("{}: too many links", wallet.display()))
}

/// The directory `path` is in.
fn directory(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// Have the disk keep the name of `path`, a file that [`replace`] has written. Its last step can fail, and a crash can
/// then bring the file back as it was before, though everybody reads the new one until then. Whoever can neither do
/// this nor write to the directory has the file and the whole file system written instead: another user may have put
/// the file there, and nothing tells whether that user's last step failed. (Linux before 5.17 does not report every
/// error of that.)
pub fn settle(path: &Path) -> io::Result<()> {
    let dir = directory(path);
    let done = File::open(dir).and_then(|dir| dir.sync_all());
    match done {
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput
            ) && access(dir, Access::WRITE_OK).is_err() =>
        {
            // The file the name ends up at. Nobody has to wait for the lock while the disk is busy.
            let file = lock_plain(path, false)?;
            file.unlock()?;
            // A file system that has given up after an error says so here, and not always to the other. One that is
            // never written to does not know this.
            match file.sync_all() {
                Err(e) if e.kind() == io::ErrorKind::InvalidInput => {}
                done => done?,
            }
            Ok(syncfs(&file)?)
        }
        done => done,
    }
}

/// Make `path`, one of the files beside the wallet file `wallet`, unless it is there: empty, and for its owner alone.
/// What root makes here is given to the user `wallet` belongs to, who could not open it otherwise. That is only ever
/// the file made here, not one that somebody has put in its place.
///
/// Another command may write to `path` as soon as it is there, so nothing is ever taken back from it: what root makes
/// for another user has a name of its own until it is that user's, and takes `path` only while nothing is there. (If it
/// is killed in between, that name stays, and may be deleted: an empty file, or a second name of the one at `path`.)
pub fn make_beside(wallet: &Path, path: &Path) -> io::Result<()> {
    if std::fs::symlink_metadata(path).is_ok() {
        return Ok(());
    }
    let made = match other_owner(wallet)? {
        None => new_file(path).map(drop),
        Some(owner) => {
            // Not made from `path`'s name, which may be as long as names can be.
            let own = directory(path).join(format!(".vortex-ng-{:016x}", random_u64()));
            let file = new_file(&own)?;
            let made = hand_over(&file, owner).and_then(|()| rename_to_free(&own, path));
            // Gone already when it was renamed.
            let _ = std::fs::remove_file(&own);
            made
        }
    };
    match made {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        made => made,
    }
}

/// A new file at `path`, for its owner alone. An error when anything is there.
fn new_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Rename `from` to `to` unless something is there.
fn rename_to_free(from: &Path, to: &Path) -> io::Result<()> {
    let renamed = renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE);
    or_link(renamed, from, to)
}

/// What `renamed` says, unless the file system cannot rename like that: then `from` gets `to` as a second name, which
/// takes no place that is not free either.
fn or_link(renamed: Result<(), Errno>, from: &Path, to: &Path) -> io::Result<()> {
    match renamed {
        Err(Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP) => std::fs::hard_link(from, to),
        renamed => Ok(renamed?),
    }
}

/// The user and the group of `wallet` (of the file itself, also when that is a link), if this process runs as root and
/// the file is not root's.
fn other_owner(wallet: &Path) -> io::Result<Option<(u32, u32)>> {
    if !geteuid().is_root() {
        return Ok(None);
    }
    match std::fs::metadata(wallet) {
        Ok(wallet) if wallet.uid() != 0 => Ok(Some((wallet.uid(), wallet.gid()))),
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(None),
    }
}

/// Give `file`, which root has made, to `user` and `group`. One that is not root's all the same, as the file system has
/// it, stays as it is.
fn hand_over(file: &File, (user, group): (u32, u32)) -> io::Result<()> {
    if file.metadata()?.uid() != 0 {
        return Ok(());
    }
    fchown(file, Some(user), Some(group))
}

/// Put a file holding `text` in `path`'s place: written and synced beside it as `<path>.new`, then renamed over
/// it. Interrupted anywhere, `path` holds either what it held or `text`, whole. It is for its owner alone, who
/// stays the one it had. Two writers at once would share the `.new`: the caller holds the lock of the file it
/// replaces ([`lock_plain`]).
pub fn replace(path: &Path, text: &str) -> io::Result<()> {
    let mut fresh = path.as_os_str().to_owned();
    fresh.push(".new");
    let fresh = PathBuf::from(fresh);
    // A new file, never one already there (left by a crash, say), nor where a link there points.
    match std::fs::remove_file(&fresh) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = new_file(&fresh)?;
    let put = keep_owner(&file, path)
        .and_then(|()| file.write_all(text.as_bytes()))
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&fresh, path));
    if put.is_err() {
        let _ = std::fs::remove_file(&fresh);
    }
    put?;
    // The new name reaches the disk with the directory.
    File::open(directory(path))?.sync_all()
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    fn new_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vortex-ng-files-{name}-{}-{:016x}",
            std::process::id(),
            vortex_ng_core::tx::random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn a_plain_file_opens_and_a_link_does_not() {
        let dir = new_dir("plain");
        let path = dir.join("w.claims");
        let mut file = open_plain(&path, OpenOptions::new().write(true).create(true)).unwrap();
        file.write_all(b"coin").unwrap();
        let mut text = String::new();
        open_plain(&path, OpenOptions::new().read(true))
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "coin");
        // A link in its place, to a file the owner can write: neither opened nor written through.
        let target = dir.join("elsewhere");
        std::fs::write(&target, "keep").unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(open_plain(&path, OpenOptions::new().read(true).write(true)).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_file_is_replaced_whole_or_not_at_all() {
        use std::os::unix::fs::PermissionsExt;
        let dir = new_dir("replace");
        let path = dir.join("w.avoid");
        std::fs::write(&path, "old").unwrap();
        // What a crash left, and a link where the new file goes: neither is written through.
        let target = dir.join("elsewhere");
        std::fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, dir.join("w.avoid.new")).unwrap();
        let mut before = File::open(&path).unwrap();
        replace(&path, "new").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        assert!(!dir.join("w.avoid.new").exists());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // The file that was there is untouched: there is no moment when `path` names half a file.
        let mut text = String::new();
        before.read_to_string(&mut text).unwrap();
        assert_eq!(text, "old");
        // A new file that cannot be made leaves the old one as it is.
        std::fs::create_dir(dir.join("w.avoid.new")).unwrap();
        assert!(replace(&path, "newer").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_replaced_file_stays_its_owners() {
        let dir = new_dir("owner");
        let path = dir.join("w.claims");
        std::fs::write(&path, "old").unwrap();
        // Only root can give a file away, and only root's commands need this.
        if std::os::unix::fs::chown(&path, Some(4_321), Some(4_322)).is_ok() {
            replace(&path, "new").unwrap();
            let now = std::fs::metadata(&path).unwrap();
            assert_eq!((now.uid(), now.gid()), (4_321, 4_322));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        } else {
            eprintln!("not checked: this needs root");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_link_to_a_wallet_leads_to_the_files_beside_the_wallet() {
        let dir = std::fs::canonicalize(new_dir("link")).unwrap();
        let (wallet, link) = (dir.join("w"), dir.join("link"));
        // Of a wallet that is not there yet too.
        assert_eq!(beside(&wallet, ".claims").unwrap(), dir.join("w.claims"));
        std::fs::write(&wallet, "").unwrap();
        assert_eq!(beside(&wallet, ".claims").unwrap(), dir.join("w.claims"));
        let between = dir.join("between");
        std::os::unix::fs::symlink(&wallet, &between).unwrap();
        std::os::unix::fs::symlink("between", &link).unwrap();
        assert_eq!(beside(&link, ".claims").unwrap(), dir.join("w.claims"));
        // One that was made beside the link is not passed over in silence.
        std::fs::write(dir.join("link.claims"), "coin\n").unwrap();
        let why = beside(&link, ".claims").unwrap_err();
        assert!(
            why.contains(dir.join("w.claims").to_str().unwrap()),
            "{why}"
        );
        assert_eq!(beside(&link, ".avoid").unwrap(), dir.join("w.avoid"));
        // Nor one beside a link on the way, which may be in another directory.
        let far = dir.join("far");
        std::fs::create_dir(&far).unwrap();
        std::os::unix::fs::symlink("../link", far.join("w")).unwrap();
        for (made, by) in [("between.podle", &link), ("link.podle", &far.join("w"))] {
            assert_eq!(beside(by, ".podle").unwrap(), dir.join("w.podle"));
            std::fs::write(dir.join(made), "").unwrap();
            let why = beside(by, ".podle").unwrap_err();
            assert!(why.contains(made), "{why}");
            std::fs::remove_file(dir.join(made)).unwrap();
        }
        // As many links as the system follows, and one whose name leaves no room for the file's.
        let mut last = wallet.clone();
        for n in 0..MOST_LINKS {
            let next = dir.join(if n == 7 {
                "n".repeat(255)
            } else {
                format!("chain-{n}")
            });
            std::os::unix::fs::symlink(&last, &next).unwrap();
            last = next;
        }
        assert!(File::open(&last).is_ok());
        assert_eq!(beside(&last, ".podle").unwrap(), dir.join("w.podle"));
        // The one beside the wallet itself is where it belongs.
        std::fs::write(dir.join("w.podle"), "").unwrap();
        assert_eq!(beside(&link, ".podle").unwrap(), dir.join("w.podle"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_file_beside_a_wallet_belongs_to_the_wallets_user() {
        let dir = new_dir("beside");
        let (wallet, path) = (dir.join("w"), dir.join("w.claims"));
        let owner = |path: &Path| {
            let file = std::fs::metadata(path).unwrap();
            (file.uid(), file.gid())
        };
        // Without a wallet there it stays its maker's, and it is made once.
        make_beside(&wallet, &path).unwrap();
        std::fs::write(&path, "one").unwrap();
        make_beside(&wallet, &path).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one");
        // A link is neither followed nor replaced.
        let (link, target) = (dir.join("w.avoid"), dir.join("elsewhere"));
        std::os::unix::fs::symlink(&target, &link).unwrap();
        make_beside(&wallet, &link).unwrap();
        assert!(!target.exists());

        std::fs::write(&wallet, "").unwrap();
        // Only root can give a file away, and only root's commands need this.
        if std::os::unix::fs::chown(&wallet, Some(4_321), Some(4_322)).is_ok() {
            // One that was there is not given away, whoever put it there.
            let before = owner(&path);
            make_beside(&wallet, &path).unwrap();
            assert_eq!(owner(&path), before);
            // The wallet may be named by a link of root's own.
            let named = dir.join("named");
            std::os::unix::fs::symlink(&wallet, &named).unwrap();
            for (n, wallet) in [&wallet, &named].into_iter().enumerate() {
                let path = dir.join(format!("new-{n}"));
                make_beside(wallet, &path).unwrap();
                assert_eq!(owner(&path), (4_321, 4_322));
            }
        } else {
            eprintln!("not checked: this needs root");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_file_is_made_beside_a_wallet_once_and_is_its_users_from_the_start() {
        let (dir, elsewhere) = (new_dir("once"), new_dir("wallet"));
        // The longest name that `replace` can take.
        let (wallet, path) = (elsewhere.join("w"), dir.join("n".repeat(251)));
        let nothing_else = || {
            let names = std::fs::read_dir(&dir).unwrap();
            names.count() == usize::from(path.exists())
        };
        std::fs::write(&wallet, "").unwrap();
        for given in [false, true] {
            if given && std::os::unix::fs::chown(&wallet, Some(4_321), Some(4_322)).is_err() {
                eprintln!("not checked: this needs root");
                break;
            }
            let user = std::fs::metadata(&wallet).unwrap().uid();
            // Of many commands that make it at once, one does, and what each writes to it stays.
            for _ in 0..50 {
                std::thread::scope(|scope| {
                    for _ in 0..8 {
                        scope.spawn(|| {
                            make_beside(&wallet, &path).unwrap();
                            let mut file =
                                open_plain(&path, OpenOptions::new().append(true)).unwrap();
                            file.write_all(b"x").unwrap();
                        });
                    }
                });
                assert_eq!(std::fs::read_to_string(&path).unwrap(), "xxxxxxxx");
                assert!(nothing_else());
                std::fs::remove_file(&path).unwrap();
            }
            // Nobody finds it there before it is the user's.
            std::thread::scope(|scope| {
                let making = scope.spawn(|| {
                    for _ in 0..2_000 {
                        make_beside(&wallet, &path).unwrap();
                        std::fs::remove_file(&path).unwrap();
                    }
                });
                while !making.is_finished() {
                    if let Ok(made) = std::fs::metadata(&path) {
                        assert_eq!(made.uid(), user);
                    }
                }
            });
            assert!(nothing_else());
        }
        // None is made for a wallet whose user cannot be told.
        if geteuid().is_root() {
            assert!(make_beside(Path::new("/dev/null/w"), &path).is_err());
            assert!(!path.exists() && nothing_else());
        }
        std::fs::remove_dir_all(dir).unwrap();
        std::fs::remove_dir_all(elsewhere).unwrap();
    }

    #[test]
    fn a_new_file_takes_only_a_free_place() {
        let dir = new_dir("free");
        let (from, to, target) = (dir.join("from"), dir.join("to"), dir.join("elsewhere"));
        // Also where the file system cannot rename like that.
        for cannot in [None, Some(Errno::INVAL)] {
            let take = || match cannot {
                None => rename_to_free(&from, &to),
                Some(e) => or_link(Err(e), &from, &to),
            };
            let taken = || take().unwrap_err().kind() == io::ErrorKind::AlreadyExists;
            std::fs::write(&from, "new").unwrap();
            std::fs::write(&to, "coin").unwrap();
            assert!(taken());
            assert_eq!(std::fs::read_to_string(&to).unwrap(), "coin");
            // Nor does it replace a link, or make what one leads to.
            std::fs::remove_file(&to).unwrap();
            std::os::unix::fs::symlink(&target, &to).unwrap();
            assert!(taken());
            assert!(!target.exists());
            std::fs::remove_file(&to).unwrap();
            take().unwrap();
            assert_eq!(std::fs::read_to_string(&to).unwrap(), "new");
            std::fs::remove_file(&to).unwrap();
        }
        // Any other error stays one.
        std::fs::write(&from, "new").unwrap();
        assert!(or_link(Err(Errno::IO), &from, &to).is_err());
        assert!(!to.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_lock_waits_for_the_file_the_name_ends_up_at() {
        let dir = new_dir("lock");
        let path = dir.join("w.avoid");
        std::fs::write(&path, "0").unwrap();
        // Each adds one to the number in the file, replacing the file each time: a lock taken on a file that has
        // been replaced since would lose some of them.
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..20 {
                        let mut file = lock_plain(&path, true).unwrap();
                        let mut text = String::new();
                        file.read_to_string(&mut text).unwrap();
                        let next = text.parse::<u32>().unwrap() + 1;
                        replace(&path, &next.to_string()).unwrap();
                    }
                });
            }
        });
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "160");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn those_who_only_read_share_the_lock() {
        let dir = new_dir("shared");
        let path = dir.join("w.claims");
        std::fs::write(&path, "0").unwrap();
        let other = File::open(&path).unwrap();
        let reading = lock_plain(&path, false).unwrap();
        other.try_lock_shared().unwrap();
        other.unlock().unwrap();
        assert!(other.try_lock().is_err());
        drop(reading);
        let writing = lock_plain(&path, true).unwrap();
        assert!(other.try_lock_shared().is_err());
        drop(writing);
        other.try_lock().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
