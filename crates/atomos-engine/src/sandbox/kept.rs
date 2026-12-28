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

use super::tree::{
    Fields, LENGTH, Leaf, Manifest, at, belong, belongs, carried, count, field, write_leaves,
};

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
    pub fn written(&self) -> Vec<u8> {
        let mut out = Vec::new();
        count(&mut out, self.gone.len());
        for path in &self.gone {
            field(&mut out, path.as_bytes());
        }
        count(&mut out, self.links.len());
        for (name, file) in &self.links {
            field(&mut out, name.as_bytes());
            field(&mut out, file.as_bytes());
        }
        out
    }

    /// Back from those bytes: the one reading of each, so that a record read
    /// is written again as the very bytes it was read from.
    ///
    /// # Errors
    ///
    /// [`io::Error`] for bytes that are not this -- a field cut short, a path
    /// not in UTF-8, a count of more than the bytes left could hold, or a
    /// byte past the record's end: the two halves of one build disagreeing
    /// about their own format.
    pub fn read(bytes: &[u8]) -> Result<Self, io::Error> {
        Self::read_from(&mut Fields::new(bytes)).ok_or_else(unreadable)
    }

    /// The record in `fields`, which it reads to their end, or none for
    /// bytes [`Staged::written`] never writes.
    fn read_from(fields: &mut Fields<'_>) -> Option<Self> {
        let mut staged = Self::default();
        // A path is a field of at least its length; a link is two.
        for _ in 0..fields.count(LENGTH)? {
            staged.gone.push(fields.text()?);
        }
        for _ in 0..fields.count(2 * LENGTH)? {
            staged.links.push((fields.text()?, fields.text()?));
        }
        fields.done().then_some(staged)
    }
}

/// What [`Staged::read`] says of bytes it does not read as a record.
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
#[derive(Debug, PartialEq, Eq)]
pub struct Fingerprint(BTreeMap<PathBuf, Stamp>);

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
        let mut stamps = BTreeMap::from([(PathBuf::new(), stamp(&fs::symlink_metadata(tree)?))]);
        let mut directories = vec![tree.to_path_buf()];
        while let Some(directory) = directories.pop() {
            for entry in fs::read_dir(&directory)? {
                let path = entry?.path();
                let metadata = fs::symlink_metadata(&path)?;
                if metadata.is_dir() {
                    directories.push(path.clone());
                }
                let name = path
                    .strip_prefix(tree)
                    .map_or(path.clone(), Path::to_path_buf);
                stamps.insert(name, stamp(&metadata));
            }
        }
        Ok(Self(stamps))
    }

    /// The first name, in order, that is not as it was: taken away, added,
    /// or changed -- and the tree itself last, which a change to a name in
    /// it changes too, so that the name is what is said. Nothing for a tree
    /// that is as it was.
    #[must_use]
    pub fn first_difference(&self, now: &Self) -> Option<String> {
        let names: BTreeSet<&PathBuf> = self.0.keys().chain(now.0.keys()).collect();
        let (root, under): (Vec<_>, Vec<_>) = names
            .into_iter()
            .partition(|name| name.as_os_str().is_empty());
        under.into_iter().chain(root).find_map(|name| {
            let shown = name.display();
            match (self.0.get(name), now.0.get(name)) {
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
        use std::path::Path;

        use atomos_syscall_process::replacement::{Existing, Name, moved};

        use crate::sandbox::kept::Fingerprint;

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
        use proptest::prelude::{Strategy, any, prop};

        use crate::sandbox::kept::Staged;

        /// Any record: paths of any text, the empty one among them, any
        /// number of them gone and linked.
        fn any_record() -> impl Strategy<Value = Staged> {
            (
                prop::collection::vec(".{0,12}", 0..4),
                prop::collection::vec((".{0,12}", ".{0,12}"), 0..4),
            )
                .prop_map(|(gone, links)| Staged { gone, links })
        }

        /// What [`Staged::read`] says of `bytes`, which are no record.
        fn refused(bytes: &[u8]) -> (std::io::ErrorKind, String) {
            let error = Staged::read(bytes).expect_err("not a record");
            (error.kind(), error.to_string())
        }

        /// The one refusal of every byte string that is no record.
        fn unreadable() -> (std::io::ErrorKind, String) {
            (
                std::io::ErrorKind::InvalidData,
                "a record of what was staged that is not one".to_owned(),
            )
        }

        /// Technique: equivalence partitions -- a record, a byte past its
        /// end, its end cut off, a path not in UTF-8. Oracle: specification
        /// -- the record's form, two counts each followed by as many fields.
        #[test]
        fn a_record_of_what_was_staged_reads_back_and_nothing_else_reads_as_one() {
            let staged = Staged {
                gone: vec!["etc/old".to_owned()],
                links: vec![("usr/bin/vi".to_owned(), "usr/bin/vim".to_owned())],
            };
            let bytes = staged.written();
            assert_eq!(Staged::read(&bytes).expect("its own record"), staged);
            assert_eq!(refused(&[bytes.as_slice(), &[0]].concat()), unreadable());
            assert_eq!(refused(&bytes[..bytes.len() - 1]), unreadable());
            let mut foreign = Staged {
                gone: vec!["x".to_owned()],
                links: Vec::new(),
            }
            .written();
            foreign[16] = 0xff;
            assert_eq!(refused(&foreign), unreadable());
            let mut linked = Staged {
                gone: Vec::new(),
                links: vec![("x".to_owned(), "y".to_owned())],
            }
            .written();
            // The file a link names, after the count, the name and the
            // file's length.
            linked[33] = 0xff;
            assert_eq!(refused(&linked), unreadable());
        }

        /// Technique: boundary value analysis -- no paths, an empty path, a
        /// count of more than the bytes left hold, a count no input could
        /// hold. Oracle: specification -- each path at least its length's
        /// eight bytes, each link two such.
        #[test]
        fn a_count_the_bytes_left_cannot_hold_is_refused_at_once() {
            let nothing = [0u8; 16];
            assert_eq!(
                Staged::read(&nothing).expect("nothing staged"),
                Staged::default()
            );
            assert_eq!(refused(&[]), unreadable(), "no count");
            assert_eq!(refused(&nothing[..8]), unreadable(), "no count of links");
            // One empty path gone: its field is its length alone.
            let one_empty = [&1u64.to_le_bytes()[..], &[0; 16]].concat();
            assert_eq!(
                Staged::read(&one_empty).expect("one empty path"),
                Staged {
                    gone: vec![String::new()],
                    links: Vec::new(),
                }
            );
            // Two paths gone in the eight bytes that hold one's length alone.
            let two = [&2u64.to_le_bytes()[..], &[0; 8]].concat();
            assert_eq!(refused(&two), unreadable());
            // Counts no input holds: refused before a path is read, so that
            // none is read for long.
            for count in [1u64 << 32, 1 << 63, u64::MAX] {
                assert_eq!(refused(&count.to_le_bytes()), unreadable(), "{count} gone");
                let links = [&[0; 8][..], &count.to_le_bytes(), &[0; 64]].concat();
                assert_eq!(refused(&links), unreadable(), "{count} links");
            }
        }

        proptest::proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Technique: property-based, over any record. Oracle:
            /// invariant -- the record written reads back as itself.
            #[test]
            fn any_record_of_what_was_staged_reads_back_as_itself(staged in any_record()) {
                let bytes = staged.written();
                proptest::prop_assert_eq!(Staged::read(&bytes).ok(), Some(staged));
            }

            /// Technique: property-based boundary, every proper prefix of
            /// any record. Oracle: specification -- a record ends where its
            /// last count says, so none cut short of that still reads.
            #[test]
            fn no_record_of_what_was_staged_reads_cut_short(staged in any_record()) {
                let bytes = staged.written();
                for end in 0..bytes.len() {
                    proptest::prop_assert!(Staged::read(&bytes[..end]).is_err(), "{end}");
                }
            }

            /// Technique: property-based, any record with one byte of it
            /// changed. Oracle: invariant -- what reads is written as the
            /// very bytes it was read from.
            #[test]
            fn a_changed_record_reads_only_as_what_writes_it(
                staged in any_record(),
                at in any::<prop::sample::Index>(),
                byte in any::<u8>(),
            ) {
                let mut bytes = staged.written();
                let at = at.index(bytes.len());
                bytes[at] = byte;
                if let Ok(read) = Staged::read(&bytes) {
                    proptest::prop_assert_eq!(read.written(), bytes);
                }
            }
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
