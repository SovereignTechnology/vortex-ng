//! The small files kept beside a wallet file (`<wallet>.claims`, `.avoid`, `.commitments`, `.funding-<txid>.hex`),
//! opened without following a symbolic link someone put in their place, and replaced whole.

use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown};
use std::path::{Path, PathBuf};

use rustix::fs::OFlags;

/// Times [`lock_plain`] opens a file that others keep replacing.
const LOCK_TRIES: usize = 1000;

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

/// [`open_plain`], and lock the file for this process alone. For a file that [`replace`] rewrites: whoever held
/// the lock may have put a new file at `path` meanwhile, so the lock counts only when it is on the file `path`
/// names; otherwise the new one is opened and locked in turn.
pub fn lock_plain(path: &Path, options: &mut OpenOptions) -> io::Result<File> {
    for _ in 0..LOCK_TRIES {
        let file = open_nofollow(path, options)?;
        file.lock()?;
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
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&fresh)?;
    let put = keep_owner(&file, path)
        .and_then(|()| file.write_all(text.as_bytes()))
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&fresh, path));
    if put.is_err() {
        let _ = std::fs::remove_file(&fresh);
    }
    put?;
    // The new name reaches the disk with the directory.
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => File::open(dir)?.sync_all(),
        _ => File::open(".")?.sync_all(),
    }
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
                        let mut file = lock_plain(&path, OpenOptions::new().read(true)).unwrap();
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
}
