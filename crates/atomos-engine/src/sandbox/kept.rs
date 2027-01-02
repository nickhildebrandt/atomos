// SPDX-License-Identifier: Apache-2.0

//! The tree the sandbox keeps on disk from one run to the next (Q-117).
//!
//! Written out whole once a build -- [`super::materialise`] -- and from then
//! on brought up to date rather than written again. What changed in the
//! image since the last run -- what modules wrote in memory, and what the
//! last run's programs changed, which came back from their upper layer and
//! went with its tmpfs (Q-308) -- is staged beside it from the image and
//! moved in, inside the sandbox, where the tree's owners exist: a file goes
//! from where it was written to where it belongs by being linked into the
//! directory it belongs in and renamed there (`moved_across`), never by a
//! rename across directories, which builds side by side would take turns
//! at. One way for both, so that the tree on disk is the image, whoever changed it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_syscall_process::replacement::moved_across;

use super::tree::{Leaf, Manifest, at, belong, belongs, carried, write_leaves};

/// What the tree on disk needs besides the files staged for it: the paths to
/// take away, and the names to give files once they are in place.
#[derive(Debug, PartialEq, Eq, Default)]
pub struct Staged {
    /// What is not in the image any more, each path with what is under it.
    pub gone: Vec<String>,
    /// Hard links, by name and the file they name: made last, when every
    /// file is where it belongs.
    pub links: Vec<(String, String)>,
}

impl Staged {
    /// As bytes, for the file the two halves of the sandbox share.
    /// Length-prefixed throughout, like the manifest beside it.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(self.gone.len() as u64).to_le_bytes());
        for path in &self.gone {
            field(&mut out, path.as_bytes());
        }
        out.extend_from_slice(&(self.links.len() as u64).to_le_bytes());
        for (name, file) in &self.links {
            field(&mut out, name.as_bytes());
            field(&mut out, file.as_bytes());
        }
        out
    }

    /// Back from those bytes.
    ///
    /// # Errors
    ///
    /// [`io::Error`] for bytes that are not this: the two halves of one build
    /// disagreeing about their own format.
    pub fn decode(bytes: &[u8]) -> Result<Self, io::Error> {
        let mut reading = Reading { bytes, at: 0 };
        let mut staged = Self::default();
        for _ in 0..reading.count()? {
            staged.gone.push(reading.text()?);
        }
        for _ in 0..reading.count()? {
            staged.links.push((reading.text()?, reading.text()?));
        }
        if reading.at != bytes.len() {
            return Err(unreadable());
        }
        Ok(staged)
    }
}

/// One length-prefixed field.
fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// Bytes read from the front.
struct Reading<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reading<'_> {
    fn take(&mut self, count: usize) -> Result<&[u8], io::Error> {
        let end = self.at.checked_add(count).ok_or_else(unreadable)?;
        let slice = self.bytes.get(self.at..end).ok_or_else(unreadable)?;
        self.at = end;
        Ok(slice)
    }

    fn count(&mut self) -> Result<usize, io::Error> {
        let raw = self.take(8)?;
        let value = u64::from_le_bytes(raw.try_into().map_err(|_| unreadable())?);
        usize::try_from(value).map_err(|_| unreadable())
    }

    fn text(&mut self) -> Result<String, io::Error> {
        let count = self.count()?;
        String::from_utf8(self.take(count)?.to_vec()).map_err(|_| unreadable())
    }
}

fn unreadable() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "a record of what was staged that is not one",
    )
}

/// Write what changed in memory since the tree on disk was last brought up to
/// date beside it, as whoever is running: each changed directory, file and
/// link into `staged`, and what cannot be staged -- what is gone, and the
/// names a file has besides its own -- written down.
///
/// Answers the manifest of what only the inside can put on the staged paths,
/// as [`super::materialise`] does for a whole tree.
///
/// # Errors
///
/// [`io::Error`], from the first path that could not be written, naming it.
pub fn stage(
    image: &Rootfs,
    changed: &BTreeSet<String>,
    staged: &Path,
) -> Result<(Manifest, Staged), io::Error> {
    fs::create_dir_all(staged)?;
    let entries = image.entries();
    let mut manifest = Manifest::default();
    let mut record = Staged::default();
    let mut leaves = Vec::new();
    for path in changed {
        let Some(entry) = entries.get(path) else {
            record.gone.push(path.clone());
            continue;
        };
        match &entry.content {
            Content::HardLink(file) => {
                record.links.push((path.clone(), file.clone()));
                continue;
            }
            Content::Directory => fs::create_dir_all(staged.join(path)).map_err(at(path))?,
            Content::File(contents) => leaves.push((path, Leaf::File(contents))),
            Content::Symlink(to) => leaves.push((path, Leaf::Symlink(to))),
        }
        manifest.entries.push(belongs(path, entry));
    }

    // A file that changed is a new file on disk, and its other names would
    // still be names of what it was: they are given again, to it.
    let a_file_changed = changed
        .iter()
        .any(|path| matches!(entries.get(path), Some(entry) if matches!(entry.content, Content::File(_))));
    if a_file_changed {
        for (path, entry) in entries {
            if let Content::HardLink(file) = &entry.content
                && changed.contains(file)
                && !changed.contains(path)
                && matches!(entries.get(file), Some(named) if matches!(named.content, Content::File(_)))
            {
                record.links.push((path.clone(), file.clone()));
            }
        }
        record.links.sort();
    }

    // The directories a staged file goes in, whether they changed or not: on
    // disk it has to be somewhere until it is moved. One at the top of the
    // tree goes in `staged` itself, made first.
    for (path, _) in &leaves {
        if let Some((parent, _)) = path.rsplit_once('/') {
            fs::create_dir_all(staged.join(parent)).map_err(at(path))?;
        }
    }
    write_leaves(staged, &leaves)?;
    Ok((manifest, record))
}

/// Bring the tree on disk up to date with what was staged beside it: what is
/// gone taken away, each staged directory made or given its owner, each staged
/// file and link given its owner and moved in, and the hard links made last.
///
/// Called inside the sandbox.
///
/// # Errors
///
/// [`io::Error`], naming the path -- every one was staged moments earlier, so
/// a failure is the tree on disk not being what the image was.
pub fn sync(
    base: &Path,
    staged: &Path,
    manifest: &Manifest,
    record: &Staged,
) -> Result<(), io::Error> {
    for path in &record.gone {
        remove(base, path).map_err(at(path))?;
    }
    for belonging in &manifest.entries {
        let path = &belonging.path;
        let from = staged.join(path);
        let to = within(base, path).map_err(at(path))?;
        if from.symlink_metadata().map_err(at(path))?.is_dir() {
            directory(&to).map_err(at(path))?;
            belong(base, belonging)?;
            only(&to, &belonging.xattrs).map_err(at(path))?;
        } else {
            belong(staged, belonging)?;
            replace(&from, &to).map_err(at(path))?;
        }
    }
    for (name, file) in &record.links {
        remove(base, name).map_err(at(name))?;
        let to = within(base, name).map_err(at(name))?;
        #[expect(
            clippy::disallowed_methods,
            reason = "a kept tree's hard links laid as data, as its record names them (§5d rule 52)"
        )]
        fs::hard_link(within(base, file).map_err(at(file))?, &to).map_err(at(name))?;
    }
    fs::remove_dir_all(staged)
}

/// Whether every directory on the way to `relative` below `root` is one -- a
/// directory, not a link to one -- asked without following any.
///
/// What every path into the kept tree is held to, because the process that
/// changes it does not stand in it: there, a link to `/run` is the build
/// machine's `/run`, and a removal through it removes the build machine's
/// files. Nothing else runs while the tree is changed -- before the programs
/// start, or once their PID namespace has ended -- so the answer stays true
/// while it is used.
fn on_directories(root: &Path, relative: &str) -> Result<bool, io::Error> {
    let mut at = root.to_path_buf();
    let mut parts: Vec<&str> = relative.split('/').collect();
    parts.pop();
    for part in parts {
        at.push(part);
        match at.symlink_metadata() {
            Ok(found) if found.is_dir() => {}
            Ok(_) => return Ok(false),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

/// A path into the kept tree, every directory on the way a directory: where
/// one is not, the tree on disk is not the image, and nothing is done there.
fn within(root: &Path, relative: &str) -> Result<PathBuf, io::Error> {
    if on_directories(root, relative)? {
        Ok(root.join(relative))
    } else {
        Err(io::Error::other(
            "something that is not a directory is on the way to it in the tree on disk, which \
             the image does not have",
        ))
    }
}

/// Take away whatever is at a path in the kept tree, a directory with what is
/// in it; nothing there -- nor below a link, where the tree has nothing --
/// is nothing to do.
fn remove(root: &Path, relative: &str) -> Result<(), io::Error> {
    if !on_directories(root, relative)? {
        return Ok(());
    }
    let path = root.join(relative);
    match path.symlink_metadata() {
        Ok(found) if found.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// A directory at a path: the one there, or a new one where there was none or
/// something else.
fn directory(path: &Path) -> Result<(), io::Error> {
    match path.symlink_metadata() {
        Ok(found) if found.is_dir() => Ok(()),
        Ok(_) => fs::remove_file(path).and_then(|()| fs::create_dir(path)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::create_dir(path),
        Err(error) => Err(error),
    }
}

/// Move something to where it belongs, over a file there and in place of a
/// directory there: never written again, so that it keeps its inode, its
/// owner, its attributes and every other name it has. Moved by
/// [`moved_across`], never renamed from the staged tree into the tree: a
/// rename across directories takes its file system's one lock for such
/// renames, which every build on the file system takes for every file it
/// moves in, so that builds side by side moved their files one at a time
/// (measurement 0476: 26 builds of a desktop at once ran this stage into
/// its limit).
fn replace(from: &Path, to: &Path) -> Result<(), io::Error> {
    if to.symlink_metadata().is_ok_and(|found| found.is_dir()) {
        fs::remove_dir_all(to)?;
    }
    // Over what is there: the tree's last version of it.
    moved_across(from, to)
}

/// Of the attributes an image carries, a directory keeps those it should have
/// and loses the others -- which setting them alone would leave.
fn only(path: &Path, wanted: &BTreeMap<String, Vec<u8>>) -> Result<(), io::Error> {
    for name in names(path)? {
        if carried(&name) && !wanted.contains_key(&name) {
            #[expect(
                clippy::disallowed_methods,
                reason = "the image's tree: a kept directory loses what the image has not"
            )]
            atomos_syscall::fs::lremovexattr(path, name.as_str())?;
        }
    }
    Ok(())
}

/// The names of the extended attributes on a path, not following a link.
fn names(path: &Path) -> Result<Vec<String>, io::Error> {
    Ok(atomos_syscall::fs::llistxattr(path)?
        .into_iter()
        .map(|name| String::from_utf8_lossy(&name).into_owned())
        .collect())
}

/// What the tree on disk is, name by name, as the kernel says it: enough to
/// tell that anything in it changed (M15.6).
///
/// Taken before the programs run, with the tree below their overlay, and
/// again after: they write to the layer above, and the one below is not
/// theirs to change. A file's inode, its size and the time its inode last
/// changed -- which the kernel sets and nobody may set back, so a change of
/// contents, of mode, of an attribute or of the owner the sandbox records is
/// a change of it.
///
/// Those times move in the ticks of the kernel's coarse clock, a few
/// milliseconds each: a change in the tick of the file's last change before
/// it would not show. So nothing may change the tree for [`Fingerprint::SETTLE`]
/// after it is taken, and every change after that is in a later tick.
///
/// Every name is kept in the order the walk met it, each read beside its
/// directory rather than from the tree's top: every run of the sandbox walks
/// the whole tree twice, and its start is mostly these walks (the image's
/// caches, docs/build/image-caches.md).
#[derive(Debug, PartialEq, Eq)]
pub struct Fingerprint(Vec<(PathBuf, Stamp)>);

/// One name's part of a [`Fingerprint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    inode: u64,
    size: u64,
    changed: (i64, i64),
}

impl Fingerprint {
    /// Two ticks of the coarsest clock Linux keeps file times by (100 Hz).
    pub const SETTLE: std::time::Duration = std::time::Duration::from_millis(20);

    /// The tree at `tree`: every name under it, and the tree itself, under
    /// the empty name.
    ///
    /// # Errors
    ///
    /// What the kernel said where a name could not be read.
    pub fn of(tree: &Path) -> Result<Self, io::Error> {
        use std::os::unix::fs::MetadataExt as _;
        let stamp = |metadata: &fs::Metadata| Stamp {
            inode: metadata.ino(),
            size: metadata.size(),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        };
        let mut stamps = vec![(PathBuf::new(), stamp(&fs::symlink_metadata(tree)?))];
        let mut directories = vec![(tree.to_path_buf(), PathBuf::new())];
        while let Some((directory, named)) = directories.pop() {
            for entry in fs::read_dir(&directory)? {
                let entry = entry?;
                // The name's own, never a link's target's: read beside the
                // directory, as `lstat` reads it.
                let metadata = entry.metadata()?;
                let name = named.join(entry.file_name());
                if metadata.is_dir() {
                    directories.push((entry.path(), name.clone()));
                }
                stamps.push((name, stamp(&metadata)));
            }
        }
        Ok(Self(stamps))
    }

    /// The first name, in order, that is not as it was: taken away, added,
    /// or changed -- and the tree itself last, which a change to a name in
    /// it changes too, so that the name is what is said. Nothing for a tree
    /// that is as it was: two walks of it meet its names in one order, and
    /// only walks that differ are put in order to find which name does.
    #[must_use]
    pub fn first_difference(&self, now: &Self) -> Option<String> {
        if self == now {
            return None;
        }
        let was: BTreeMap<&PathBuf, &Stamp> =
            self.0.iter().map(|(name, stamp)| (name, stamp)).collect();
        let is: BTreeMap<&PathBuf, &Stamp> =
            now.0.iter().map(|(name, stamp)| (name, stamp)).collect();
        let names: BTreeSet<&PathBuf> = was.keys().chain(is.keys()).copied().collect();
        let (root, under): (Vec<_>, Vec<_>) = names
            .into_iter()
            .partition(|name| name.as_os_str().is_empty());
        under.into_iter().chain(root).find_map(|name| {
            let shown = name.display();
            match (was.get(name), is.get(name)) {
                (Some(_), None) => Some(format!("/{shown} was taken away")),
                (None, Some(_)) => Some(format!("/{shown} was added")),
                (Some(was), Some(is)) if was != is => Some(format!("/{shown} was changed")),
                _ => None,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    mod fingerprints {
        use std::hash::{DefaultHasher, Hash as _, Hasher as _};
        use std::path::Path;

        use atomos_syscall_process::replacement::{Existing, Name, moved};

        use crate::sandbox::kept::{Fingerprint, Stamp};

        /// A fingerprint of `names` met in that order, each with a stamp of
        /// its own (its inode the name's hash), those in `changed` with
        /// another size.
        fn walked(names: &[&str], changed: &[&str]) -> Fingerprint {
            Fingerprint(
                names
                    .iter()
                    .map(|name| {
                        let mut hasher = DefaultHasher::new();
                        name.hash(&mut hasher);
                        let stamp = Stamp {
                            inode: hasher.finish(),
                            size: if changed.contains(name) { 2 } else { 1 },
                            changed: (0, 0),
                        };
                        (std::path::PathBuf::from(name), stamp)
                    })
                    .collect(),
            )
        }

        /// Verifies: REQ-BUILD-440. Technique: metamorphic -- the same names
        /// met in another order, as a directory's entries may be when it is
        /// read again (overlayfs' merged directories, a directory rehashed).
        /// Oracle: a fingerprint is what each name's stamp is, whatever the
        /// order of the walk: the same stamps are no difference, and the
        /// first name that differs is the first in the names' own order.
        #[test]
        fn names_met_in_another_order_are_no_difference_and_a_change_is_named_in_order() {
            let walk = ["", "usr", "usr/bin", "usr/bin/sh", "etc"];
            let again = ["", "etc", "usr", "usr/bin/sh", "usr/bin"];
            assert_ne!(walked(&walk, &[]), walked(&again, &[]), "another order");
            assert_eq!(
                walked(&walk, &[]).first_difference(&walked(&again, &[])),
                None
            );
            assert_eq!(
                walked(&again, &[]).first_difference(&walked(&walk, &[])),
                None
            );
            assert_eq!(
                walked(&walk, &[]).first_difference(&walked(&again, &["usr/bin/sh"])),
                Some("/usr/bin/sh was changed".to_owned())
            );
            // Two changed, the later name met first, by the tree before and
            // by the tree after: the earlier name is said either way.
            assert_eq!(
                walked(&again, &[]).first_difference(&walked(&walk, &["usr/bin/sh", "etc"])),
                Some("/etc was changed".to_owned())
            );
            assert_eq!(
                walked(&walk, &[]).first_difference(&walked(&again, &["usr/bin/sh", "etc"])),
                Some("/etc was changed".to_owned())
            );
        }

        /// Verifies: REQ-BUILD-440. Technique: metamorphic -- two names of
        /// the same length trade their stamps, as a rename over another name
        /// leaves them. Oracle: each name keeps a stamp of its own, so the
        /// trade is a change, named by the first of the two in order.
        #[test]
        fn two_names_that_trade_their_stamps_are_a_change() {
            let walk = ["", "usr", "usr/bin", "usr/bin/sh", "etc"];
            let before = walked(&walk, &[]);
            let stamp_of = |name: &str| {
                before
                    .0
                    .iter()
                    .find(|(path, _)| path == Path::new(name))
                    .map(|(_, stamp)| *stamp)
                    .expect("a name of the walk")
            };
            let (usr, etc) = (stamp_of("usr"), stamp_of("etc"));
            let mut traded = walked(&walk, &[]);
            for (path, taken) in &mut traded.0 {
                if path == Path::new("usr") {
                    *taken = etc;
                } else if path == Path::new("etc") {
                    *taken = usr;
                }
            }
            assert_eq!(
                walked(&walk, &[]).first_difference(&traded),
                Some("/etc was changed".to_owned())
            );
        }

        fn tree(name: &str) -> tempfile::TempDir {
            let temporary = tempfile::Builder::new()
                .prefix(&format!("atomos-fingerprint-{name}-"))
                .tempdir()
                .expect("a directory of the test's own");
            let at = temporary.path();
            std::fs::create_dir_all(at.join("usr/bin")).expect("a tree");
            std::fs::write(at.join("usr/bin/sh"), b"#!").expect("a file");
            std::fs::write(at.join("etc"), b"x").expect("a file");
            temporary
        }

        fn after(name: &str, change: impl FnOnce(&Path)) -> Option<String> {
            let temporary = tree(name);
            let at = temporary.path();
            let before = Fingerprint::of(at).expect("read");
            #[expect(
                clippy::disallowed_methods,
                reason = "the case's subject: the kernel's coarse clock let pass two ticks past the tree's change times, which nobody may set and no event marks"
            )]
            std::thread::sleep(Fingerprint::SETTLE);
            change(at);

            before.first_difference(&Fingerprint::of(at).expect("read"))
        }

        #[test]
        fn a_tree_as_it_was_has_no_difference_and_every_change_is_one() {
            assert_eq!(
                after("same", |at| {
                    let _ = std::fs::read(at.join("usr/bin/sh"));
                }),
                None,
                "reading changes nothing"
            );
            assert_eq!(
                after("written", |at| std::fs::write(at.join("usr/bin/sh"), b"#?")
                    .expect("written")),
                Some("/usr/bin/sh was changed".to_owned())
            );
            assert_eq!(
                after("mode", |at| {
                    use std::os::unix::fs::PermissionsExt as _;
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "made here: the test changes the mode of its own temporary tree"
                    )]
                    std::fs::set_permissions(
                        at.join("etc"),
                        std::fs::Permissions::from_mode(0o600),
                    )
                    .expect("a mode");
                }),
                Some("/etc was changed".to_owned())
            );
            assert_eq!(
                after("gone", |at| std::fs::remove_file(at.join("etc"))
                    .expect("removed")),
                Some("/etc was taken away".to_owned())
            );
            // The directory it is added to changes too, and comes first.
            assert_eq!(
                after("added", |at| std::fs::write(at.join("usr/bin/new"), b"")
                    .expect("added")),
                Some("/usr/bin was changed".to_owned())
            );
            // Added at the top, where the directory it changes is the tree's,
            // which is said last: the name is.
            assert_eq!(
                after("added-at-the-top", |at| std::fs::write(at.join("new"), b"")
                    .expect("added")),
                Some("/new was added".to_owned())
            );
            // Replaced by a file of the same name and size: another inode.
            assert_eq!(
                after("replaced", |at| {
                    std::fs::write(at.join("other"), b"y").expect("written");
                    moved(
                        Name::path(&at.join("other")),
                        Name::path(&at.join("etc")),
                        Existing::Replaced,
                    )
                    .expect("renamed");
                }),
                Some("/etc was changed".to_owned())
            );
            // The tree itself, which no name in it says.
            assert_eq!(
                after("root", |at| {
                    use std::os::unix::fs::PermissionsExt as _;
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "made here: the test changes the mode of its own temporary tree"
                    )]
                    std::fs::set_permissions(at, std::fs::Permissions::from_mode(0o700))
                        .expect("a mode");
                }),
                Some("/ was changed".to_owned())
            );
        }
    }

    mod records {
        use crate::sandbox::kept::Staged;

        #[test]
        fn a_record_of_what_was_staged_reads_back_and_nothing_else_reads_as_one() {
            let staged = Staged {
                gone: vec!["etc/old".to_owned()],
                links: vec![("usr/bin/vi".to_owned(), "usr/bin/vim".to_owned())],
            };
            let bytes = staged.encode();
            assert_eq!(Staged::decode(&bytes).expect("its own record"), staged);
            let refused = |bytes: &[u8]| {
                let error = Staged::decode(bytes).expect_err("not a record");
                (error.kind(), error.to_string())
            };
            let unreadable = (
                std::io::ErrorKind::InvalidData,
                "a record of what was staged that is not one".to_owned(),
            );
            // A byte past its end, its end cut off, and a path not in UTF-8.
            assert_eq!(refused(&[bytes.as_slice(), &[0]].concat()), unreadable);
            assert_eq!(refused(&bytes[..bytes.len() - 1]), unreadable);
            let mut foreign = Staged {
                gone: vec!["x".to_owned()],
                links: Vec::new(),
            }
            .encode();
            foreign[16] = 0xff;
            assert_eq!(refused(&foreign), unreadable);
            // A count past what any slice could hold.
            assert_eq!(refused(&u64::MAX.to_le_bytes()), unreadable);
        }
    }

    mod paths {

        use crate::sandbox::kept::{directory, only, remove, within};

        fn tree(name: &str) -> tempfile::TempDir {
            let temporary = tempfile::Builder::new()
                .prefix(&format!("atomos-kept-{name}-"))
                .tempdir()
                .expect("a directory of the test's own");
            let at = temporary.path();
            std::fs::create_dir_all(at.join("tree/usr")).expect("a tree");
            std::fs::create_dir_all(at.join("outside")).expect("a directory outside it");
            std::fs::write(at.join("outside/file"), b"the build machine's").expect("a file");
            temporary
        }

        /// A name longer than any a file system takes, which the kernel refuses
        /// rather than finds absent.
        fn too_long() -> String {
            "n".repeat(300)
        }

        #[test]
        fn nothing_is_done_through_a_link_or_a_file_on_the_way_into_the_tree() {
            let temporary = tree("on-the-way");
            let at = temporary.path();
            let root = at.join("tree");
            std::os::unix::fs::symlink(at.join("outside"), root.join("run")).expect("a link");
            std::fs::write(root.join("etc"), b"a file").expect("a file");
            for through in ["run/file", "etc/hosts", "usr/../run/file"] {
                let error = within(&root, through).expect_err("refused");
                assert_eq!(error.kind(), std::io::ErrorKind::Other, "{through}");
                assert!(
                    error
                        .to_string()
                        .starts_with("something that is not a directory is on the way"),
                    "{through}: {}",
                    atomos_error::said(&error)
                );
            }
            // Nor taken away: below a link the tree has nothing.
            remove(&root, "run/file").expect("nothing to do");
            assert_eq!(
                std::fs::read(at.join("outside/file")).expect("still there"),
                b"the build machine's"
            );
            assert_eq!(
                within(&root, "usr/bin").expect("on directories"),
                root.join("usr/bin")
            );
        }

        #[test]
        fn a_name_the_kernel_refuses_is_an_error_and_not_something_absent() {
            let temporary = tree("refused");
            let at = temporary.path();
            let root = at.join("tree");
            let long = too_long();
            let refused = Some(std::io::ErrorKind::InvalidFilename);
            // On the way to it, at it, and where a directory is to be made.
            let on_the_way = within(&root, &format!("{long}/x")).err();
            assert_eq!(on_the_way.map(|error| error.kind()), refused);
            assert_eq!(
                remove(&root, &long).err().map(|error| error.kind()),
                refused
            );
            let made = directory(&root.join(&long)).err();
            assert_eq!(made.map(|error| error.kind()), refused);
        }

        #[test]
        fn a_directory_is_made_in_place_of_a_file_and_keeps_only_the_attributes_it_should() {
            let temporary = tree("attributes");
            let at = temporary.path();
            let made = at.join("tree/usr/share");
            std::fs::write(&made, b"a file where a directory belongs").expect("a file");
            directory(&made).expect("made");
            assert!(made.is_dir());
            let set = |name: &str| {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "made here: the test marks the directory it just made"
                )]
                atomos_syscall::fs::lsetxattr(&made, name, b"x")
                    .expect("a file system with user attributes");
            };
            set("user.wanted");
            set("user.unwanted");
            let wanted =
                std::collections::BTreeMap::from([("user.wanted".to_owned(), b"x".to_vec())]);
            only(&made, &wanted).expect("attributes set");
            assert_eq!(
                crate::sandbox::kept::names(&made).expect("listed"),
                ["user.wanted"]
            );
        }
    }
}
