//! The small files kept beside a wallet file (`<wallet>.claims`, `.avoid`, `.commitments`), opened without
//! following a symbolic link someone put in their place.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use rustix::fs::OFlags;

/// Open `path` with `options` (owner-only when it creates the file), and make sure the file opened is the plain
/// file named `path`. A symbolic link at `path` is refused before anything is read or written: the open does not
/// follow one (`O_NOFOLLOW`, so it creates nothing at a link's target either), and the open's descriptor and the
/// name must be the same plain file afterwards. Someone who can rename files into the wallet's directory can still
/// put another plain file there; that is outside what this guards against.
pub(crate) fn open_plain(path: &Path, options: &mut OpenOptions) -> io::Result<File> {
    let refused = || io::Error::other("not a plain file (a symbolic link is not followed)");
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && !meta.is_file()
    {
        return Err(refused());
    }
    let nofollow = i32::try_from(OFlags::NOFOLLOW.bits()).map_err(|_| refused())?;
    let file = options.mode(0o600).custom_flags(nofollow).open(path)?;
    let opened = file.metadata()?;
    let named = std::fs::symlink_metadata(path)?;
    if !opened.is_file()
        || !named.is_file()
        || named.dev() != opened.dev()
        || named.ino() != opened.ino()
    {
        return Err(refused());
    }
    Ok(file)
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
}
