//! Filesystem access under a directory the tenant controls. The daemon runs as root and the
//! tenant owns its data directory and socket directory, so every path component below the
//! pinned root is hostile: it may be a symlink, replaced at any moment. Every operation here
//! is relative to an open directory descriptor, opens each component with `O_NOFOLLOW`,
//! creates files exclusively under unpredictable names, and changes ownership and mode only
//! through descriptors, never through pathnames.

use std::{
    ffi::{OsStr, OsString},
    io::{Error, ErrorKind, Read, Result, Write},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Component, Path},
};

use rustix::{
    fs::{AtFlags, FileType, Mode, OFlags, RawMode, RenameFlags},
    io::Errno,
};

const MAX_READ: u64 = 4 << 20;

fn io(errno: Errno) -> Error {
    Error::from(errno)
}

/// One name inside a directory: a single normal component. Names stay raw bytes (`OsStr`)
/// throughout: a Unix file name need not be text, and a converted name is a different name.
fn component(name: &OsStr) -> Result<&OsStr> {
    let mut parts = Path::new(name).components();
    match (parts.next(), parts.next()) {
        (Some(Component::Normal(only)), None) if only == name && !name.as_bytes().contains(&0) => {
            Ok(name)
        }
        _ => Err(Error::new(
            ErrorKind::InvalidInput,
            "not a single path component",
        )),
    }
}

/// A directory opened without following a symlink at its last component.
pub(super) struct Dir(OwnedFd);

impl Dir {
    /// The pinned root: the path's own components are the daemon's (configuration), but the
    /// last one is still refused if it is a symlink.
    pub(super) fn open_root(path: &Path) -> Result<Self> {
        rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(Self)
        .map_err(io)
    }

    pub(super) fn try_clone(&self) -> Result<Self> {
        Ok(Self(
            rustix::io::fcntl_dupfd_cloexec(&self.0, 0).map_err(io)?,
        ))
    }

    pub(super) fn fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }

    /// The directory called `name`, which must be a real directory.
    pub(super) fn sub(&self, name: impl AsRef<OsStr>) -> Result<Self> {
        rustix::fs::openat(
            &self.0,
            component(name.as_ref())?,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(Self)
        .map_err(io)
    }

    pub(super) fn sub_opt(&self, name: impl AsRef<OsStr>) -> Result<Option<Self>> {
        match self.sub(name) {
            Ok(dir) => Ok(Some(dir)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// A relative path of normal components, every one opened as a real directory.
    pub(super) fn walk(&self, relative: &Path) -> Result<Self> {
        let mut current = Self(rustix::io::fcntl_dupfd_cloexec(&self.0, 0).map_err(io)?);
        for part in relative.components() {
            let Component::Normal(name) = part else {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "not a relative normal path",
                ));
            };
            current = current.sub(name)?;
        }
        Ok(current)
    }

    pub(super) fn kind(&self, name: impl AsRef<OsStr>) -> Result<Option<FileType>> {
        match rustix::fs::statat(
            &self.0,
            component(name.as_ref())?,
            AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(stat) => Ok(Some(FileType::from_raw_mode(stat.st_mode as RawMode))),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(io(error)),
        }
    }

    pub(super) fn exists(&self, name: impl AsRef<OsStr>) -> bool {
        matches!(self.kind(name), Ok(Some(_)))
    }

    pub(super) fn is_file(&self, name: impl AsRef<OsStr>) -> bool {
        matches!(self.kind(name), Ok(Some(FileType::RegularFile)))
    }

    /// The names in the directory, with what they are (never followed).
    pub(super) fn entries(&self) -> Result<Vec<(OsString, FileType)>> {
        let mut dir = rustix::fs::Dir::read_from(&self.0).map_err(io)?;
        let mut out = Vec::new();
        while let Some(entry) = dir.read() {
            let entry = entry.map_err(io)?;
            let raw = entry.file_name().to_bytes();
            if raw == b"." || raw == b".." {
                continue;
            }
            let name = OsString::from_vec(raw.to_vec());
            // FUSE and network filesystems can return DT_UNKNOWN even for ordinary directories.
            let kind = if entry.file_type() == FileType::Unknown {
                self.kind(&name)?
                    .ok_or_else(|| Error::from(ErrorKind::NotFound))?
            } else {
                entry.file_type()
            };
            if kind == FileType::Unknown {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "unknown directory entry type",
                ));
            }
            out.push((name, kind));
        }
        Ok(out)
    }

    /// A regular file, never a symlink, read whole.
    pub(super) fn read(&self, name: impl AsRef<OsStr>) -> Result<Vec<u8>> {
        let fd = rustix::fs::openat(
            &self.0,
            component(name.as_ref())?,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(io)?;
        if FileType::from_raw_mode(rustix::fs::fstat(&fd).map_err(io)?.st_mode as RawMode)
            != FileType::RegularFile
        {
            return Err(Error::new(ErrorKind::InvalidData, "not a regular file"));
        }
        // One byte past the limit is read: a longer file is an error, never a silent prefix.
        let mut out = Vec::new();
        std::fs::File::from(fd)
            .take(MAX_READ + 1)
            .read_to_end(&mut out)?;
        if out.len() as u64 > MAX_READ {
            return Err(Error::new(ErrorKind::InvalidData, "the file is too large"));
        }
        Ok(out)
    }

    pub(super) fn read_string(&self, name: impl AsRef<OsStr>) -> Result<String> {
        String::from_utf8(self.read(name)?)
            .map_err(|_| Error::new(ErrorKind::InvalidData, "not text"))
    }

    pub(super) fn marker(&self, name: impl AsRef<OsStr>) -> Option<String> {
        self.read_string(name)
            .ok()
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty())
    }

    /// A recorded relative place, kept as the raw bytes of the path it is.
    pub(super) fn read_place(&self, name: impl AsRef<OsStr>) -> Result<Option<std::path::PathBuf>> {
        match self.read(name) {
            Ok(bytes) => Ok(
                (!bytes.is_empty()).then(|| std::path::PathBuf::from(OsString::from_vec(bytes)))
            ),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Writes a file atomically: an exclusive temporary under an unpredictable name, owned and
    /// moded through its descriptor, then renamed over `name`.
    pub(super) fn write(
        &self,
        name: impl AsRef<OsStr>,
        contents: impl AsRef<[u8]>,
        owner: (u32, u32),
    ) -> Result<()> {
        let name = component(name.as_ref())?;
        let temp = format!(".dbev-tmp-{}", uuid::Uuid::new_v4().simple());
        let fd = rustix::fs::openat(
            &self.0,
            &temp,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(io)?;
        let finish = || -> Result<()> {
            let mut file = std::fs::File::from(fd.as_fd().try_clone_to_owned()?);
            file.write_all(contents.as_ref())?;
            file.sync_all()?;
            rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o600)).map_err(io)?;
            rustix::fs::fchown(
                &fd,
                Some(rustix::fs::Uid::from_raw(owner.0)),
                Some(rustix::fs::Gid::from_raw(owner.1)),
            )
            .map_err(io)?;
            rustix::fs::renameat(&self.0, &temp, &self.0, name).map_err(io)?;
            self.sync()
        };
        let result = finish();
        if result.is_err() {
            let _ = rustix::fs::unlinkat(&self.0, &temp, AtFlags::empty());
        }
        result
    }

    /// A new directory, owned through its descriptor.
    pub(super) fn mkdir(
        &self,
        name: impl AsRef<OsStr>,
        mode: u32,
        owner: (u32, u32),
    ) -> Result<Self> {
        let name = component(name.as_ref())?;
        match rustix::fs::mkdirat(&self.0, name, Mode::from_raw_mode(mode as RawMode)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(error) => return Err(io(error)),
        }
        let dir = self.sub(name)?;
        dir.secure(mode, owner)?;
        Ok(dir)
    }

    pub(super) fn secure(&self, mode: u32, owner: (u32, u32)) -> Result<()> {
        rustix::fs::fchmod(&self.0, Mode::from_raw_mode(mode as RawMode)).map_err(io)?;
        rustix::fs::fchown(
            &self.0,
            Some(rustix::fs::Uid::from_raw(owner.0)),
            Some(rustix::fs::Gid::from_raw(owner.1)),
        )
        .map_err(io)
    }

    pub(super) fn owner(&self) -> Result<(u32, u32)> {
        let stat = rustix::fs::fstat(&self.0).map_err(io)?;
        Ok((stat.st_uid, stat.st_gid))
    }

    /// The directory's device and inode: what a later lookup of the same path must still find.
    pub(super) fn identity(&self) -> Result<(u64, u64)> {
        let stat = rustix::fs::fstat(&self.0).map_err(io)?;
        Ok((stat.st_dev, stat.st_ino))
    }

    /// Renames `from` here to `to` in `target`, within one filesystem, and never replaces: the
    /// kernel refuses an existing destination (`RENAME_NOREPLACE`) in the same step, so no
    /// destination created in between is overwritten. A filesystem that cannot do that refuses
    /// the rename; there is no fallback to a check followed by a plain rename.
    pub(super) fn rename_to(
        &self,
        from: impl AsRef<OsStr>,
        target: &Dir,
        to: impl AsRef<OsStr>,
    ) -> Result<()> {
        let (from, to) = (component(from.as_ref())?, component(to.as_ref())?);
        match rustix::fs::renameat_with(&self.0, from, &target.0, to, RenameFlags::NOREPLACE) {
            Ok(()) => {}
            Err(Errno::EXIST) => {
                return Err(Error::new(
                    ErrorKind::AlreadyExists,
                    "the destination exists",
                ));
            }
            Err(Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP) => {
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    "the filesystem cannot rename without replacing",
                ));
            }
            Err(error) => return Err(io(error)),
        }
        self.sync()?;
        target.sync()
    }

    pub(super) fn remove_file(&self, name: impl AsRef<OsStr>) -> Result<()> {
        match rustix::fs::unlinkat(&self.0, component(name.as_ref())?, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(error) => Err(io(error)),
        }
    }

    /// Removes a file, a symlink (the link itself) or a whole directory tree, never following
    /// a link out of it.
    pub(super) fn remove_tree(&self, name: impl AsRef<OsStr>) -> Result<()> {
        let name = name.as_ref();
        match self.kind(name)? {
            None => Ok(()),
            Some(FileType::Directory) => {
                let child = self.sub(name)?;
                for (entry, _) in child.entries()? {
                    child.remove_tree(&entry)?;
                }
                match rustix::fs::unlinkat(&self.0, component(name)?, AtFlags::REMOVEDIR) {
                    Ok(()) | Err(Errno::NOENT) => Ok(()),
                    Err(error) => Err(io(error)),
                }
            }
            Some(_) => self.remove_file(name),
        }
    }

    pub(super) fn sync(&self) -> Result<()> {
        rustix::fs::fsync(&self.0).map_err(io)
    }

    /// Bytes in the regular files below, links not followed. A directory that cannot be
    /// listed or opened is an error: a measurement that missed part of the tree is not a
    /// smaller number.
    pub(super) fn tree_bytes(&self) -> Result<u64> {
        let mut total = 0_u64;
        for (name, kind) in self.entries()? {
            match kind {
                FileType::Directory => total = total.saturating_add(self.sub(&name)?.tree_bytes()?),
                FileType::RegularFile => {
                    let stat =
                        rustix::fs::statat(&self.0, name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW)
                            .map_err(io)?;
                    total = total.saturating_add(u64::try_from(stat.st_size).unwrap_or(0));
                }
                FileType::Symlink => {}
                _ => {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "unexpected file type in the data directory",
                    ));
                }
            }
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    use super::*;

    fn me() -> (u32, u32) {
        let meta = std::fs::metadata("/proc/self").expect("self");
        (meta.uid(), meta.gid())
    }

    #[test]
    fn a_symlink_at_any_position_is_refused_and_nothing_outside_is_touched() -> anyhow::Result<()> {
        let outside = tempfile::tempdir()?;
        let victim = outside.path().join("victim");
        std::fs::write(&victim, "precious")?;
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644))?;
        let root_dir = tempfile::tempdir()?;
        let root = Dir::open_root(root_dir.path())?;
        // A symlinked directory component, in the middle of a walk and as a leaf.
        symlink(outside.path(), root_dir.path().join("linked"))?;
        assert!(root.sub("linked").is_err());
        assert!(root.walk(Path::new("linked/anything")).is_err());
        assert!(root.mkdir("linked", 0o700, me()).is_err());
        // A symlinked file is not read, written through, or removed through.
        symlink(&victim, root_dir.path().join("file"))?;
        assert!(root.read("file").is_err());
        root.write("file", "replacement", me())?;
        assert_eq!(std::fs::read_to_string(&victim)?, "precious");
        assert!(
            !std::fs::symlink_metadata(root_dir.path().join("file"))?
                .file_type()
                .is_symlink()
        );
        // A planted temporary name does not matter: names are unpredictable and exclusive, and a
        // link in the way of a rename is replaced, not followed.
        symlink(&victim, root_dir.path().join("target"))?;
        root.write("target", "again", me())?;
        assert_eq!(std::fs::read_to_string(&victim)?, "precious");
        // Removing a tree that contains a link removes the link, not what it points to.
        std::fs::create_dir(root_dir.path().join("tree"))?;
        symlink(outside.path(), root_dir.path().join("tree").join("escape"))?;
        symlink(&victim, root_dir.path().join("tree").join("file"))?;
        root.remove_tree("tree")?;
        assert!(victim.exists() && outside.path().exists());
        assert_eq!(
            std::fs::metadata(&victim)?.permissions().mode() & 0o777,
            0o644
        );
        // Names are single components.
        for bad in ["../x", "a/b", "..", ".", ""] {
            assert!(root.write(bad, "x", me()).is_err(), "{bad}");
        }
        // A root that is itself a link is refused.
        symlink(outside.path(), root_dir.path().join("rootlink"))?;
        assert!(Dir::open_root(&root_dir.path().join("rootlink")).is_err());
        Ok(())
    }

    #[test]
    fn renames_never_replace_and_stay_inside_the_pinned_directories() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let root = Dir::open_root(dir.path())?;
        root.write("a", "one", me())?;
        root.write("b", "two", me())?;
        assert!(root.rename_to("a", &root, "b").is_err());
        let sub = root.mkdir("sub", 0o700, me())?;
        root.rename_to("a", &sub, "moved")?;
        assert_eq!(sub.read_string("moved")?, "one");
        assert!(!root.exists("a"));
        assert_eq!(root.entries()?.len(), 2);
        Ok(())
    }

    #[test]
    fn a_rename_onto_an_empty_directory_that_appeared_is_refused_atomically() -> anyhow::Result<()>
    {
        let dir = tempfile::tempdir()?;
        let root = Dir::open_root(dir.path())?;
        // An empty destination directory is exactly what a plain rename would silently replace.
        let from = root.mkdir("from", 0o700, me())?;
        from.write("data", "kept", me())?;
        root.mkdir("to", 0o700, me())?;
        let error = root
            .rename_to("from", &root, "to")
            .expect_err("must not replace");
        assert_eq!(error.kind(), ErrorKind::AlreadyExists);
        assert_eq!(root.sub("from")?.read_string("data")?, "kept");
        assert!(root.sub("to")?.entries()?.is_empty());
        // Racing creators of the destination: whoever wins, nothing is ever replaced.
        for round in 0..50 {
            let source = format!("src{round}");
            let destination = format!("dst{round}");
            root.mkdir(&source, 0o700, me())?;
            let path = dir.path().join(&destination);
            let creator = std::thread::spawn(move || std::fs::create_dir(path));
            let renamed = root.rename_to(&source, &root, &destination);
            let created = creator.join().expect("thread");
            assert!(
                renamed.is_ok() != created.is_ok(),
                "exactly one of them made the destination: {renamed:?} {created:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_read_past_the_limit_is_an_error_not_a_truncation() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let root = Dir::open_root(dir.path())?;
        let limit = usize::try_from(MAX_READ)?;
        std::fs::write(dir.path().join("exact"), vec![b'x'; limit])?;
        assert_eq!(root.read("exact")?.len(), limit);
        std::fs::write(dir.path().join("over"), vec![b'x'; limit + 1])?;
        assert!(root.read("over").is_err());
        Ok(())
    }

    #[test]
    fn names_that_are_not_text_are_walked_removed_and_measured_as_they_are() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let root = Dir::open_root(dir.path())?;
        let odd = OsString::from_vec(vec![b'f', 0xff, 0xfe, b'x']);
        std::fs::create_dir(dir.path().join("tree"))?;
        std::fs::write(dir.path().join("tree").join(&odd), vec![b'x'; 10])?;
        let tree = root.sub("tree")?;
        assert_eq!(tree.entries()?[0].0, odd);
        assert_eq!(tree.tree_bytes()?, 10);
        root.remove_tree("tree")?;
        assert!(!root.exists("tree"));
        Ok(())
    }

    #[test]
    fn recorded_places_round_trip_whitespace_and_non_text_bytes() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = Dir::open_root(temp.path())?;
        let place = OsString::from_vec(vec![b'1', b'8', b'/', 0xff, b' ', b'\n']);
        root.write("place", place.as_bytes(), me())?;
        assert_eq!(
            root.read_place("place")?.as_deref(),
            Some(Path::new(&place))
        );
        Ok(())
    }

    #[test]
    fn a_tree_that_cannot_be_measured_is_an_error_not_a_smaller_number() -> anyhow::Result<()> {
        if rustix::process::geteuid().is_root() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let root = Dir::open_root(dir.path())?;
        let sub = dir.path().join("sealed");
        std::fs::create_dir(&sub)?;
        std::fs::write(sub.join("big"), vec![b'x'; 4096])?;
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o000))?;
        let measured = root.tree_bytes();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700))?;
        assert!(measured.is_err());
        Ok(())
    }
}
