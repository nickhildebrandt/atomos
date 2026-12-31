// SPDX-License-Identifier: Apache-2.0

//! Writing the image out, and reading what came back.
//!
//! The two ends of the sandbox's boundary. The builder writes the tree as
//! **itself** — it has no privilege and cannot do otherwise — and hands over a
//! manifest saying who each path should belong to. Inside the sandbox that
//! manifest is applied, because there the builder *is* root; what runs sees a
//! root filesystem with the ownership the image describes.
//!
//! Coming back the other way, the sandbox reads what the programs changed:
//! the upper layer of the overlay they ran on, which is the kernel's own record
//! of their work rather than a comparison of ours (Q-117).

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};

/// What the builder could not put on the files it wrote.
///
/// Ownership and extended attributes, by path -- and the mode, which the
/// builder does not set: a directory the image keeps read-only would refuse
/// what goes into it ([`materialise`]). The inside sets each after the owner.
#[derive(Debug, PartialEq, Eq, Default)]
pub struct Manifest {
    /// One entry per path, in path order.
    pub entries: Vec<Belongs>,
}

/// One path, and everything about it only the inside of the sandbox can set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Belongs {
    /// The path, as the image keys it.
    pub path: String,
    /// Who it belongs to.
    pub owner: Owner,
    /// The mode to set after the ownership, or `None` for a symbolic link —
    /// whose mode means nothing and whose `chmod` would follow it.
    pub mode: Option<u32>,
    /// The attributes of the `user.` namespace the image carries, but
    /// overlayfs's own.
    pub xattrs: BTreeMap<String, Vec<u8>>,
}

impl Manifest {
    /// The manifest as bytes, for the one file the two sides share.
    ///
    /// Length-prefixed throughout, like everything else this project writes
    /// down: two different manifests must never produce one stream of bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.entries.len() * 64);
        for belongs in &self.entries {
            field(&mut out, belongs.path.as_bytes());
            out.extend_from_slice(&belongs.owner.uid.to_le_bytes());
            out.extend_from_slice(&belongs.owner.gid.to_le_bytes());
            // A mode, or no mode: four bytes and a byte saying whether they
            // mean anything, rather than a number standing in for "nothing".
            out.push(u8::from(belongs.mode.is_some()));
            out.extend_from_slice(&belongs.mode.unwrap_or_default().to_le_bytes());
            out.extend_from_slice(&(belongs.xattrs.len() as u64).to_le_bytes());
            for (name, value) in &belongs.xattrs {
                field(&mut out, name.as_bytes());
                field(&mut out, value);
            }
        }
        out
    }

    /// The manifest back from those bytes.
    ///
    /// # Errors
    ///
    /// [`io::Error`] for bytes that are not a manifest. Nothing but this
    /// program writes one, so that means the two halves of one build
    /// disagreeing about their own format.
    pub fn decode(bytes: &[u8]) -> Result<Self, io::Error> {
        let mut entries = Vec::new();
        let mut at = 0usize;

        let take = |at: &mut usize, count: usize| -> Result<&[u8], io::Error> {
            let end = at.checked_add(count).ok_or_else(truncated)?;
            let slice = bytes.get(*at..end).ok_or_else(truncated)?;
            *at = end;
            Ok(slice)
        };
        let length = |at: &mut usize| -> Result<usize, io::Error> {
            let raw = take(at, 8)?;
            let value = u64::from_le_bytes(raw.try_into().unwrap_or_default());
            usize::try_from(value).map_err(|_| truncated())
        };

        while at < bytes.len() {
            let count = length(&mut at)?;
            let path =
                String::from_utf8(take(&mut at, count)?.to_vec()).map_err(|_| truncated())?;
            let uid = u32::from_le_bytes(take(&mut at, 4)?.try_into().unwrap_or_default());
            let gid = u32::from_le_bytes(take(&mut at, 4)?.try_into().unwrap_or_default());
            let told = take(&mut at, 1)?[0] != 0;
            let mode = u32::from_le_bytes(take(&mut at, 4)?.try_into().unwrap_or_default());

            let pairs = length(&mut at)?;
            let mut xattrs = BTreeMap::new();
            for _ in 0..pairs {
                let count = length(&mut at)?;
                let name =
                    String::from_utf8(take(&mut at, count)?.to_vec()).map_err(|_| truncated())?;
                let count = length(&mut at)?;
                xattrs.insert(name, take(&mut at, count)?.to_vec());
            }
            entries.push(Belongs {
                path,
                owner: Owner::user(uid, gid),
                mode: told.then_some(mode),
                xattrs,
            });
        }
        Ok(Self { entries })
    }
}

/// One length-prefixed field.
fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn truncated() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "a manifest that ends in the middle of itself",
    )
}

/// `work` for every item, on every core, answered in the items' order.
///
/// A tree going in and out of the sandbox is tens of thousands of paths, each
/// a question of its own to the filesystem, and asking them one after another
/// was most of what a package step cost besides the packages
/// ([measurement 0020]). Strided rather than in runs, so that a directory of
/// large files does not fall to one core; and answered in order, so that the
/// first error is the one a single pass would have stopped at, and anything
/// decided by order is decided the same.
///
/// [measurement 0020]: ../../../../docs/measurements/0020-the-tree-on-every-core.md
pub(crate) fn on_every_core<T: Sync, R: Send>(
    items: &[T],
    work: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let cores = std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .min(items.len().max(1));
    let work = &work;
    let mut out: Vec<Option<R>> = std::iter::repeat_with(|| None).take(items.len()).collect();
    std::thread::scope(|scope| {
        let shares: Vec<_> = (0..cores)
            .map(|first| {
                scope.spawn(atomos_journal::event::inherited(move || {
                    (first..items.len())
                        .step_by(cores)
                        .map(|index| (index, work(&items[index])))
                        .collect::<Vec<_>>()
                }))
            })
            .collect();
        for share in shares {
            let answered = share
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
            for (index, answer) in answered {
                out[index] = Some(answer);
            }
        }
    });
    out.into_iter().flatten().collect()
}

/// Write the image into a directory, as whoever is running.
///
/// Answers the manifest of everything it could not apply.
///
/// # Errors
///
/// [`io::Error`], from the first path that could not be written, naming it.
pub fn materialise(image: &Rootfs, root: &Path) -> Result<Manifest, io::Error> {
    fs::create_dir_all(root)?;
    // The one directory that is not one of the image's paths, so nothing else
    // gives it a mode: an image's root is 0755, whatever the builder's umask
    // made it. Under 077 it was 0700, and a maintainer script that dropped to
    // its own account -- mandb, as `man` -- could not reach its own library.
    fs::set_permissions(root, fs::Permissions::from_mode(0o755))?;
    let mut manifest = Manifest::default();
    // A hard link is another name for a file that has to exist already, and
    // the file is not always earlier in path order -- `usr/bin/other` sorts
    // before `usr/bin/thing`. So they are made afterwards, when everything
    // they could name is there.
    let mut links: Vec<(&String, &String)> = Vec::new();
    // Files and links once every directory is there, on every core.
    let mut leaves: Vec<(&String, Leaf<'_>)> = Vec::new();

    // Directories in path order, so a directory exists before what goes in
    // it: the image keeps its entries sorted and a parent sorts before its
    // children. No mode is set on anything here: what the builder writes is
    // given away inside the sandbox, which sets every mode after the owner
    // ([`take_ownership`]) -- and a directory the image keeps read-only would
    // otherwise refuse what goes into it.
    for (path, entry) in image.entries() {
        match &entry.content {
            Content::Directory => fs::create_dir_all(root.join(path)).map_err(at(path))?,
            Content::HardLink(to) => links.push((path, to)),
            Content::File(contents) => leaves.push((path, Leaf::File(contents))),
            Content::Symlink(to) => leaves.push((path, Leaf::Symlink(to))),
        }
        manifest.entries.push(belongs(path, entry));
    }
    write_leaves(root, &leaves)?;

    for (path, to) in links {
        let target = root.join(path);
        let _ = fs::remove_file(&target);
        #[expect(
            clippy::disallowed_methods,
            reason = "a build tree's hard links laid as data, as the layer records them (§5d rule 52)"
        )]
        fs::hard_link(root.join(to), &target).map_err(at(path))?;
    }
    Ok(manifest)
}

/// The order a tree is laid in, entry by entry: what a directory of a file
/// system that lists its entries as they were made -- a file system in
/// memory, a small directory of ext4's -- says of it to a program that
/// reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum Laying {
    /// Each directory's entries in the order of their names: every build's
    /// root, read-only trees and carried places (`laid_in_order`).
    #[default]
    InOrder,
    /// Each directory's entries the other way round: the variations
    /// harness's second build, so that a build that reads a directory's
    /// order is found by what it made ([`crate::sandbox::Sandbox::repeated`]).
    Reversed,
}

/// [`materialise`] with every directory's entries made in `laying`'s
/// order, so that a directory made here lists them in one order on a file
/// system that lists them as they were made -- a build that read them in
/// the order writers raced to would be one that differs from itself. The
/// order is part of the work split, not a reason to lay one entry after the
/// other: each directory's entries are made by one worker, the directories
/// of one depth on every core at once, after those of the depth above,
/// which made them (a toolchain's 20,000 files, laid one after the other,
/// took 1.1 s on a build VM; laid so, 0.16 to 0.18 s on another, where
/// every entry on every core in no one order took 0.15 s). A directory the
/// tree names no entry for is made first, in the order of its first entry;
/// the hard links last, in order, once what they name is there. Every mode
/// given ([`give_modes`]); no owner, which the builder alone owns here.
///
/// # Errors
///
/// [`io::Error`], from a path that could not be written, naming it.
pub(super) fn laid_in_order(image: &Rootfs, root: &Path, laying: Laying) -> Result<(), io::Error> {
    let manifest = made_in_order(image, root, laying)?;
    give_modes(root, &manifest)
}

/// [`laid_in_order`]'s every entry made, its modes not yet given: what
/// they are given by, once every tree laid at one place is there, so that
/// a directory one tree keeps read-only refuses nothing another lays in it.
///
/// # Errors
///
/// [`io::Error`], from a path that could not be written, naming it.
pub(super) fn made_in_order(
    image: &Rootfs,
    root: &Path,
    laying: Laying,
) -> Result<Manifest, io::Error> {
    fs::create_dir_all(root)?;
    fs::set_permissions(root, fs::Permissions::from_mode(0o755))?;
    let mut manifest = Manifest::default();
    let mut links: Vec<(&String, &String)> = Vec::new();
    let mut by_depth: Vec<BTreeMap<&str, Vec<(&String, &Entry)>>> = Vec::new();
    for (path, entry) in in_laying_order(image, laying) {
        manifest.entries.push(belongs(path, entry));
        let parent = path.rsplit_once('/').map_or("", |(parent, _)| parent);
        if !parent.is_empty() && !image.entries().contains_key(parent) {
            fs::create_dir_all(root.join(parent)).map_err(at(path))?;
        }
        if let Content::HardLink(to) = &entry.content {
            links.push((path, to));
            continue;
        }
        let depth = path.split('/').count();
        if by_depth.len() < depth {
            by_depth.resize_with(depth, BTreeMap::new);
        }
        if let Some(directories) = by_depth.get_mut(depth - 1) {
            directories.entry(parent).or_default().push((path, entry));
        }
    }
    for directories in &by_depth {
        let each: Vec<&Vec<(&String, &Entry)>> = directories.values().collect();
        on_every_core(&each, |entries| laid_one_after_the_other(root, entries))
            .into_iter()
            .collect::<Result<(), io::Error>>()?;
    }
    for (path, to) in links {
        #[expect(
            clippy::disallowed_methods,
            reason = "a build tree's hard links laid as data, as the layer records them (§5d rule 52)"
        )]
        fs::hard_link(root.join(to), root.join(path)).map_err(at(path))?;
    }
    Ok(manifest)
}

/// The `entries` of one directory under `root`, made one after the other
/// in their order: a hard link is never among them.
fn laid_one_after_the_other(root: &Path, entries: &[(&String, &Entry)]) -> Result<(), io::Error> {
    for (path, entry) in entries {
        let target = root.join(path);
        match &entry.content {
            Content::Directory => fs::create_dir_all(&target),
            Content::File(contents) => fs::write(&target, contents),
            Content::Symlink(to) => std::os::unix::fs::symlink(to, &target),
            Content::HardLink(_) => Ok(()),
        }
        .map_err(at(path))?;
    }
    Ok(())
}

/// The entries of `image` in `laying`'s order: by the paths' parts, not
/// their bytes, so that each directory's entries come in the order of
/// their names, or the other way round -- by bytes `b-x` lies between `b`
/// and `b/c`, and reversed, `b` would still be made before `b-x`, as the
/// parent of `b/c`.
fn in_laying_order(image: &Rootfs, laying: Laying) -> Vec<(&String, &Entry)> {
    let mut entries: Vec<(&String, &Entry)> = image.entries().iter().collect();
    entries.sort_by(|(one, _), (other, _)| {
        let order = Path::new(one.as_str())
            .components()
            .cmp(Path::new(other.as_str()).components());
        match laying {
            Laying::InOrder => order,
            Laying::Reversed => order.reverse(),
        }
    });
    entries
}

/// What only the inside of the sandbox can put on a path of the image.
pub(super) fn belongs(path: &str, entry: &Entry) -> Belongs {
    Belongs {
        path: path.to_owned(),
        owner: entry.owner,
        // Not for a link: its mode means nothing, and `chmod` on one
        // follows it.
        mode: match entry.content {
            Content::Symlink(_) => None,
            _ => Some(entry.mode),
        },
        // What comes back out carries: none on a link, and of the rest
        // only what [`carried`] names -- so a step that runs the sandbox
        // changes no attribute by running it.
        xattrs: match entry.content {
            Content::Symlink(_) => BTreeMap::new(),
            _ => kept(&entry.xattrs),
        },
    }
}

/// What [`materialise`] writes once every directory is there.
pub(super) enum Leaf<'a> {
    File(&'a [u8]),
    Symlink(&'a str),
}

/// Files and links, on every core, into directories that are there.
///
/// Written by this process while other threads of it may fork -- two
/// sandboxes of one test process at once -- where §5d rule 36 asks a file
/// a process starts to be written before it has a thread that forks. No
/// program is started from this tree but through the overlay laid over it
/// as its lower layer, the programs' root, and a fork's copy of a
/// descriptor of a lower layer's file does not make the overlay's file
/// busy (measurement 0242). A test of this module
/// (`a_file_of_the_tree_held_open_for_writing_starts_through_the_sandbox_s_overlay`)
/// holds that on every kernel it runs on, with the overlay's own options,
/// and fails by name where it no longer does: the leaves are then to be
/// written by a process of their own.
pub(super) fn write_leaves(root: &Path, leaves: &[(&String, Leaf<'_>)]) -> Result<(), io::Error> {
    on_every_core(leaves, |(path, leaf)| {
        let target = root.join(path);
        match leaf {
            Leaf::File(contents) => fs::write(&target, contents),
            // Replaced rather than added to: a second run over the same work
            // directory is a run, not a failure.
            Leaf::Symlink(to) => {
                let _ = fs::remove_file(&target);
                std::os::unix::fs::symlink(to, &target)
            }
        }
        .map_err(at(path))
    })
    .into_iter()
    .collect()
}

/// Apply what only the inside of the sandbox can: ownership and attributes.
///
/// # Errors
///
/// [`io::Error`], naming the path -- every path in the manifest was written by
/// [`materialise`] moments earlier, so a failure here is the sandbox not
/// being what it was supposed to be.
pub fn take_ownership(root: &Path, manifest: &Manifest) -> Result<(), io::Error> {
    // Each path on its own, every core at once: one path's owner, mode and
    // attributes are still set in that order, by one thread.
    on_every_core(&manifest.entries, |belongs| belong(root, belongs))
        .into_iter()
        .collect()
}

/// Every path of the tree under `root`, `root` too, given the times the
/// image ships with: its access and its modification at 0, as the packer
/// stamps them -- for the cache builders (§15.18), whose caches record the
/// times of what they were built from, so that what they record is what a
/// reader of the shipped image finds. A link's own times, never its
/// target's. The change time is the kernel's, which no call sets; the
/// packed image has none of its own.
///
/// # Errors
///
/// [`io::Error`], naming the path.
pub(super) fn at_shipped_times(root: &Path) -> Result<(), io::Error> {
    let shipped = atomos_syscall::time::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let times = atomos_syscall::fs::Timestamps {
        last_access: shipped,
        last_modification: shipped,
    };
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let at = |source: io::Error| {
            io::Error::new(source.kind(), format!("{}: {source}", path.display()))
        };
        if fs::symlink_metadata(&path).map_err(at)?.is_dir() {
            for child in fs::read_dir(&path).map_err(at)? {
                pending.push(child.map_err(at)?.path());
            }
        }
        atomos_syscall::fs::utimensat(
            atomos_syscall::fs::CWD,
            path.as_path(),
            &times,
            atomos_syscall::fs::AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(io::Error::from)
        .map_err(at)?;
    }
    Ok(())
}

/// One path given to whom the manifest says.
pub(super) fn belong(root: &Path, belongs: &Belongs) -> Result<(), io::Error> {
    let target = root.join(&belongs.path);
    // Never follows a link: the link's own ownership is what a root
    // filesystem records, and following one would give away the ownership
    // of whatever it points at.
    let at = at(&belongs.path);
    // An owner the namespace does not map -- one past the range of
    // subordinate ids -- is refused by the kernel here, naming the path.
    std::os::unix::fs::lchown(&target, Some(belongs.owner.uid), Some(belongs.owner.gid))
        .map_err(&at)?;

    // And the mode after it, which the builder did not set.
    if let Some(mode) = belongs.mode {
        fs::set_permissions(&target, fs::Permissions::from_mode(mode)).map_err(&at)?;
    }

    for (name, value) in &belongs.xattrs {
        // On the path itself, like the owner: this runs before the root
        // is changed, and followed, an absolute link would put the
        // attribute on the build machine's file.
        atomos_syscall::fs::lsetxattr(&target, name, value)
            .map_err(|error| at(io::Error::from(error)))?;
    }
    Ok(())
}

/// What the programs changed, read off the upper layer of the overlay they
/// ran on.
#[derive(Debug)]
pub struct Changes {
    /// The paths that are not there any more, each with everything under it:
    /// a whiteout where the programs took something away, and what an opaque
    /// directory hides of the one it replaced.
    pub gone: Vec<String>,
    /// What is at each path the programs left something at -- a file they
    /// wrote, a directory they made or changed, and the directories above
    /// them, which an overlay copies up on the way.
    pub kept: Rootfs,
}

/// What overlayfs marks a directory with that replaced the lower one rather
/// than being laid over it, in a user namespace.
const OPAQUE: &str = "user.overlay.opaque";

/// Read the upper layer of an overlay back as what changed, against the lower
/// layer it was laid over.
///
/// Called inside the sandbox, where the ownership on disk is the ownership the
/// image means.
///
/// # Errors
///
/// [`io::Error`] from the first path that could not be read, naming it -- or
/// that is something an image cannot carry.
pub fn read_upper(upper: &Path, lower: &Path) -> Result<Changes, io::Error> {
    read_layer(upper, Some(lower))
}

/// Read a recipe's output directory back as a tree: every path in it, where
/// the image has it.
///
/// Not an overlay's layer: nothing in it is a whiteout or marks a directory
/// opaque, so a character device numbered 0, 0 is refused as every device
/// node is, and no attribute hides anything.
///
/// # Errors
///
/// As [`read_upper`].
pub(super) fn read_output(output: &Path) -> Result<Rootfs, io::Error> {
    read_layer(output, None).map(|changes| changes.kept)
}

/// [`read_upper`], over the layer `lower` lies under, or a directory alone.
#[expect(
    clippy::disallowed_methods,
    reason = "the sandbox's read-back -- an overlay's upper layer, or a recipe's output directory -- holds what the programs left as a tree of its own, which goes into the image only through the tree's read-back door (ci/owners.tsv)"
)]
fn read_layer(upper: &Path, lower: Option<&Path>) -> Result<Changes, io::Error> {
    // Every path first, and then read in path order -- the order the image
    // keeps them in -- so that of two names for one inode the file is the one
    // that sorts first, and the hard link never names something that comes
    // after it (§13).
    let mut found: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut gone = Vec::new();
    let mut pending = vec![(String::new(), upper.to_path_buf())];
    while let Some((prefix, directory)) = pending.pop() {
        let here = at(&prefix);
        for child in fs::read_dir(&directory).map_err(&here)? {
            let child = child.map_err(&here)?;
            let name = text(child.file_name(), &prefix, "a name")?;
            let relative = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let path = child.path();
            let metadata = path.symlink_metadata().map_err(at(&relative))?;
            if lower.is_some() && whiteout(&metadata) {
                gone.push(relative);
                continue;
            }
            if metadata.is_dir() {
                if let Some(lower) = lower
                    && opaque(&path).map_err(at(&relative))?
                {
                    hidden(&path, &lower.join(&relative), &relative, &mut gone)?;
                }
                pending.push((relative.clone(), path.clone()));
            }
            found.insert(relative, path);
        }
    }
    gone.sort_unstable();

    // Read on every core; what order decides -- which of two names for one
    // inode is the file -- decided in order afterwards.
    let found: Vec<(String, PathBuf)> = found.into_iter().collect();
    let read = on_every_core(&found, |(relative, path)| {
        read_entry(path, relative).map_err(at(relative))
    });
    let mut inodes: BTreeMap<(u64, u64), String> = BTreeMap::new();
    let mut entries: BTreeMap<String, Entry> = BTreeMap::new();
    for ((relative, path), read) in found.into_iter().zip(read) {
        let (entry, inode) = read?;
        let entry = match inode {
            // A file with more than one name is a hard link, and which name
            // is the file is decided by which one comes first in path order
            // (§13). Its contents are read for that one only. Both names are
            // up here: an overlay links a name to a file below it by copying
            // the file up first.
            Some(key) => {
                if let Some(first) = inodes.get(&key) {
                    Entry {
                        content: Content::HardLink(first.clone()),
                        ..entry
                    }
                } else {
                    inodes.insert(key, relative.clone());
                    Entry {
                        content: Content::File(fs::read(&path).map_err(at(&relative))?),
                        ..entry
                    }
                }
            }
            None => entry,
        };
        entries.insert(relative, entry);
    }
    // Held to the rule anyway, because it is what the next step is given.
    Ok(Changes {
        gone,
        kept: Rootfs::seeded(entries).map_err(io::Error::other)?,
    })
}

/// Whether something is overlayfs saying a name was taken away: a character
/// device numbered 0, 0, which a program cannot make (the image carries no
/// devices, and the sandbox refuses one left behind).
fn whiteout(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    metadata.file_type().is_char_device() && metadata.rdev() == 0
}

/// Whether a directory in the upper layer replaced the one below rather than
/// being laid over it.
fn opaque(path: &Path) -> Result<bool, io::Error> {
    match atomos_syscall::fs::lgetxattr(path, OPAQUE) {
        Ok(value) => Ok(value == b"y"),
        Err(atomos_syscall_process::Errno::NODATA) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// What an opaque directory hides of the lower one: every name below it that
/// the upper layer does not have, and below a directory both have, the same
/// again -- the lower one's contents are hidden all the way down.
///
/// Never through a link: the lower layer is read by a process that does not
/// stand in the tree, where a link to `/run` is the build machine's `/run`.
/// A link below an opaque directory hides nothing -- the overlay did not merge
/// through it either.
fn hidden(
    upper: &Path,
    lower: &Path,
    relative: &str,
    gone: &mut Vec<String>,
) -> Result<(), io::Error> {
    // Nothing below to hide: a directory the lower layer did not have, or had
    // as something else.
    match lower.symlink_metadata() {
        Ok(found) if found.is_dir() => {}
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(at(relative)(error)),
    }
    let children = fs::read_dir(lower).map_err(at(relative))?;
    for child in children {
        let child = child.map_err(at(relative))?;
        let name = text(child.file_name(), relative, "a name")?;
        let below = format!("{relative}/{name}");
        match upper.join(&name).symlink_metadata() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => gone.push(below),
            Err(error) => return Err(at(&below)(error)),
            Ok(above) if above.is_dir() && !whiteout(&above) => {
                if child.file_type().map_err(at(&below))?.is_dir() {
                    hidden(&upper.join(&name), &child.path(), &below, gone)?;
                }
            }
            // A file, a link or a whiteout up here hides all of it already.
            Ok(_) => {}
        }
    }
    Ok(())
}

/// A path of the manifest, and the mode it is given.
type Moded<'a> = (&'a String, u32);

/// Give what [`materialise`] wrote the modes the manifest says, as whoever
/// is running: the builder, who owns all of it and needs no namespace to set
/// a mode. Owners and attributes stay as they are -- a recipe's root is the
/// builder's alone, read-only to its programs (roadmap M24.6).
///
/// What is not a directory first, on every core; then the directories,
/// deepest first, so that one the manifest makes read-only is so only once
/// nothing more is put in it.
///
/// # Errors
///
/// [`io::Error`] from the first path whose mode could not be set, naming it.
pub(crate) fn give_modes(root: &Path, manifest: &Manifest) -> Result<(), io::Error> {
    // A link has no mode of its own, and setting one would follow it.
    let (directories, rest): (Vec<Moded<'_>>, Vec<Moded<'_>>) = manifest
        .entries
        .iter()
        .filter_map(|belongs| belongs.mode.map(|mode| (&belongs.path, mode)))
        .partition(|(path, _)| {
            root.join(path)
                .symlink_metadata()
                .is_ok_and(|found| found.is_dir())
        });
    let moded = |(path, mode): &Moded<'_>| {
        fs::set_permissions(root.join(path), fs::Permissions::from_mode(*mode)).map_err(at(path))
    };
    on_every_core(&rest, moded)
        .into_iter()
        .collect::<Result<(), io::Error>>()?;
    directories.iter().rev().try_for_each(moded)
}

/// An error, said about the image path it happened at: a tree is a hundred
/// thousand paths, and "No such file or directory" alone does not say which.
pub(super) fn at(path: &str) -> impl Fn(io::Error) -> io::Error + '_ {
    move |error| {
        io::Error::new(
            error.kind(),
            format!("/{path}: {}", atomos_error::said(&error)),
        )
    }
}

/// A name read back as the text an image names paths with, or a refusal.
///
/// Not made into text by replacing what is not: two names that differ only in
/// such bytes would become one name, and one of the two files would be gone
/// without a word (§6a).
fn text(raw: std::ffi::OsString, within: &str, what: &str) -> Result<String, io::Error> {
    raw.into_string().map_err(|raw| {
        io::Error::other(format!(
            "/{within} holds {what} \"{}\" that is not UTF-8, which an image cannot name; \
             a program in the sandbox left it behind",
            raw.as_encoded_bytes().escape_ascii()
        ))
    })
}

/// One thing on disk, as the image would hold it -- except a file with more
/// than one name, whose contents wait for [`collect`] to say whether this name
/// is the file or a link to it, and which comes with its inode.
fn read_entry(path: &Path, relative: &str) -> Result<(Entry, Option<(u64, u64)>), io::Error> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = path.symlink_metadata()?;
    // The owner on disk, as the namespace maps it: the id the image means,
    // whatever subordinate id the build machine keeps it under.
    let owner = Owner::user(metadata.uid(), metadata.gid());
    let mode = metadata.mode() & 0o7777;

    if metadata.is_symlink() {
        let to = text(fs::read_link(path)?.into_os_string(), relative, "a link to")?;
        return Ok((
            Entry {
                content: Content::Symlink(to),
                mode,
                owner,
                xattrs: BTreeMap::new(),
            },
            None,
        ));
    }

    // A pipe, a socket or a device node is something a running machine makes,
    // not something an image carries -- and reading a pipe as a file would
    // wait for a writer that never comes.
    if !metadata.is_dir() && !metadata.is_file() {
        return Err(io::Error::other(format!(
            "/{relative} is a pipe, a socket or a device node, which an image does not carry; \
             a program in the sandbox left it behind"
        )));
    }

    let xattrs = attributes(path, relative)?;
    let mode = laid(mode, metadata.is_dir(), relative);
    if metadata.is_dir() {
        return Ok((
            Entry {
                content: Content::Directory,
                mode,
                owner,
                xattrs,
            },
            None,
        ));
    }
    let named_twice = metadata.nlink() > 1;
    Ok((
        Entry {
            content: Content::File(if named_twice {
                Vec::new()
            } else {
                fs::read(path)?
            }),
            mode,
            owner,
            xattrs,
        },
        named_twice.then(|| (metadata.dev(), metadata.ino())),
    ))
}

/// The extended attributes an image carries: the `user.` namespace, which
/// is anybody's to set. Not a file's capabilities, which a maintainer
/// script sets with `setcap`: no file of an image raises a privilege
/// (decision 0325), and the build is told, path by path ([`attributes`]).
///
/// Everything else on a path out here is the build machine's rather than the
/// image's — an `SELinux` label the host's policy gave every file it saw made,
/// an IMA hash, a default ACL inherited from the cache directory — and taken
/// along it would make the image depend on where it was built (§13).
///
/// Except overlayfs's own, in the `user.` namespace because the sandbox's
/// overlay is mounted in a user namespace: what it marks its layers with is
/// how it reads them, and carried into the tree it would be read as marks on
/// the next run's lower layer.
pub(super) fn carried(name: &str) -> bool {
    name.starts_with("user.") && !name.starts_with("user.overlay.")
}

/// The mode a file a program left is read back with: its own, less what
/// raises a privilege, which no image carries (decision 0325) -- said, path
/// by path, where a program set it.
fn laid(mode: u32, directory: bool, relative: &str) -> u32 {
    let laid = crate::unprivileged::laid(mode, directory);
    if laid != mode {
        super::notice(&set_id_dropped(mode, relative));
    }
    laid
}

/// What is said of the set-user-ID or set-group-ID bit of a file a program
/// left, which the image does not carry.
fn set_id_dropped(mode: u32, relative: &str) -> String {
    let bits = match mode & crate::unprivileged::SET_ID {
        0o4000 => "its set-user-ID bit",
        0o2000 => "its set-group-ID bit",
        _ => "its set-user-ID and set-group-ID bits",
    };
    format!(
        "/{relative} is in the image without {bits}, as no file of an image raises a privilege \
         (decision 0325)"
    )
}

/// What is said of the capabilities a program set on a file, which the
/// image does not carry.
fn capability_dropped(relative: &str) -> String {
    format!(
        "/{relative} is in the image without the capabilities a program set on it, as no file \
         of an image raises a privilege (decision 0325)"
    )
}

/// POSIX ACLs, as the kernel keeps them. The image's filesystem, squashfs,
/// has no place for them -- its attributes are `user.`, `trusted.` and
/// `security.` alone -- so none is carried: a program in the sandbox sets
/// one as on any filesystem, and what it set is not in the image (Q-305).
/// The build is told, path by path ([`attributes`]).
pub(super) const ACLS: [&str; 2] = ["system.posix_acl_access", "system.posix_acl_default"];

/// A path a layer of a container image puts into a tree, held as a step's
/// file is read back ([`read_entry`]): its mode less what raises a
/// privilege, the attributes an image carries, and what is said of each bit
/// and attribute it does not carry, path by path.
pub(crate) fn held(
    mode: u32,
    directory: bool,
    xattrs: &BTreeMap<String, Vec<u8>>,
    relative: &str,
) -> (u32, BTreeMap<String, Vec<u8>>, Vec<String>) {
    let laid = crate::unprivileged::laid(mode, directory);
    let mut said = Vec::new();
    if laid != mode {
        said.push(set_id_dropped(mode, relative));
    }
    let listed: Vec<String> = xattrs.keys().cloned().collect();
    said.extend(not_carried(&listed, relative));
    (laid, kept(xattrs), said)
}

/// Of these attributes, the ones an image carries.
pub(crate) fn kept(xattrs: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, Vec<u8>> {
    xattrs
        .iter()
        .filter(|(name, _)| carried(name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

/// The extended attributes on a path, by name, the ones an image carries --
/// and a notice for each access control list it does not carry, which the
/// kernel keeps only where it says more than the file's mode (acl(5)), and
/// for a file's capabilities.
///
/// Each list and value is read whole by atomos-syscall, which asks how long
/// it is before it reads it (decision 0125).
fn attributes(path: &Path, relative: &str) -> Result<BTreeMap<String, Vec<u8>>, io::Error> {
    let mut out = BTreeMap::new();
    let listed: Vec<String> = atomos_syscall::fs::listxattr(path)?
        .into_iter()
        .map(|name| String::from_utf8_lossy(&name).into_owned())
        .collect();
    for said in not_carried(&listed, relative) {
        super::notice(&said);
    }
    let kept = listed.into_iter().filter(|name| carried(name));
    for name in kept {
        let value = atomos_syscall::fs::getxattr(path, name.as_str())?;
        out.insert(name, value);
    }
    Ok(out)
}

/// What is said of the attributes `listed` on `relative` that the image
/// does not carry: each access control list, and a file's capabilities.
fn not_carried(listed: &[String], relative: &str) -> Vec<String> {
    listed
        .iter()
        .filter_map(|name| {
            if ACLS.contains(&name.as_str()) {
                Some(acl_dropped(name, relative))
            } else if name == crate::unprivileged::CAPABILITY {
                Some(capability_dropped(relative))
            } else {
                None
            }
        })
        .collect()
}

/// What is said of an access control list a program set, which the image
/// does not carry: which kind, and where.
fn acl_dropped(attribute: &str, relative: &str) -> String {
    let kind = if attribute.ends_with("default") {
        "a default access control list"
    } else {
        "an access control list"
    };
    format!(
        "{kind} was set on /{relative}, and is not in the image, whose filesystem cannot carry \
         one (Q-305)"
    )
}

#[cfg(test)]
mod tests {
    use super::{
        acl_dropped, at_shipped_times, attributes, capability_dropped, carried, held,
        in_laying_order, not_carried, read_entry, set_id_dropped,
    };

    /// What laying a tree the size of a toolchain costs, on every core
    /// ([`super::materialise`], its directories' entries in the order its
    /// writers race to) and in one fixed order ([`super::laid_in_order`]):
    /// 2,000 directories of ten files of 48 KiB each, some 940 MiB, laid
    /// into the test's own directory under `TMPDIR`. What decides whether a
    /// handed tree may be laid in one order one entry after the other, or
    /// needs the order made part of the work split (the coordinator's
    /// ruling on imagerepeat's review, 2026-12-29: above one second).
    #[test]
    #[ignore = "a measurement: run it with --ignored when what laying a handed tree in one \
                order costs is in question"]
    fn a_toolchain_sized_tree_laid_on_every_core_and_in_one_order() {
        use atomos_modulekit::rootfs::{Entry, Rootfs};
        let mut image = Rootfs::new();
        for top in 0..200 {
            image
                .put(&format!("/d{top}"), Entry::directory(0o755))
                .expect("put");
            for below in 0..10 {
                let directory = format!("/d{top}/e{below}");
                image.put(&directory, Entry::directory(0o755)).expect("put");
                for file in 0..10 {
                    image
                        .put(
                            &format!("{directory}/f{file}"),
                            Entry::file(vec![7u8; 48 * 1024], 0o644),
                        )
                        .expect("put");
                }
            }
        }
        let scratch = tempfile::Builder::new()
            .prefix("atomos-laid-")
            .tempdir()
            .expect("a directory of the test's own");
        let started = std::time::Instant::now();
        let every_core = scratch.path().join("every-core");
        let manifest = super::materialise(&image, &every_core).expect("laid");
        super::give_modes(&every_core, &manifest).expect("modes");
        let on_every_core = started.elapsed();
        let started = std::time::Instant::now();
        super::laid_in_order(
            &image,
            &scratch.path().join("in-order"),
            super::Laying::InOrder,
        )
        .expect("laid");
        let in_one_order = started.elapsed();
        eprintln!(
            "20,000 files, 2,200 directories, under {}: on every core {on_every_core:?}, in one \
             order {in_one_order:?}",
            scratch.path().display()
        );
    }

    /// Verifies: REQ-BUILD-725. Technique: equivalence partitions of what
    /// a tree holds -- directories three deep, files, a link and a second
    /// name of a file -- laid in
    /// either order. Oracle: `laid_in_order`'s documentation: the order is
    /// how the tree is made, never what it holds; every entry is there,
    /// with its content and its mode, whichever worker made it.
    #[test]
    fn a_tree_laid_by_directories_on_every_core_holds_every_entry_in_either_order() {
        use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
        let mut image = Rootfs::new();
        for directory in ["/usr", "/usr/lib", "/usr/lib/deep", "/etc"] {
            image.put(directory, Entry::directory(0o755)).expect("put");
        }
        for (path, contents) in [
            ("/usr/lib/deep/one", "1"),
            ("/usr/lib/two", "2"),
            ("/etc/three", "3"),
            ("/etc/four", "4"),
        ] {
            image
                .write(path, contents.as_bytes(), 0o640)
                .expect("write");
        }
        image
            .put("/usr/lib/link", Entry::symlink("two"))
            .expect("put");
        let mut second = Entry::file(Vec::new(), 0o640);
        second.content = Content::HardLink("usr/lib/two".to_owned());
        image.put("/usr/lib/again", second).expect("put");
        let scratch = tempfile::Builder::new()
            .prefix("atomos-in-order-")
            .tempdir()
            .expect("a directory of the test's own");
        let laid = |laying, name: &str| -> Vec<(String, Content, u32)> {
            let at = scratch.path().join(name);
            super::laid_in_order(&image, &at, laying).expect("laid");
            let read = super::read_output(&at).expect("read back");
            read.entries()
                .iter()
                .map(|(path, entry)| (path.clone(), entry.content.clone(), entry.mode))
                .collect()
        };
        let in_order = laid(super::Laying::InOrder, "in-order");
        assert_eq!(in_order, laid(super::Laying::Reversed, "reversed"));
        let paths: Vec<&str> = in_order.iter().map(|(path, ..)| path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "etc",
                "etc/four",
                "etc/three",
                "usr",
                "usr/lib",
                "usr/lib/again",
                "usr/lib/deep",
                "usr/lib/deep/one",
                "usr/lib/link",
                "usr/lib/two",
            ]
        );
        assert!(
            in_order
                .iter()
                .any(|(path, content, mode)| path == "etc/three"
                    && *content == Content::File(b"3".to_vec())
                    && *mode == 0o640)
        );
    }

    /// Verifies: REQ-BUILD-725. Technique: boundary -- a name that sorts
    /// between a directory and its entries by bytes (`b-x` between `b` and
    /// `b/c`). Oracle: `Laying`'s documentation: each directory's entries
    /// in the order of their names, or reversed, whatever lies below them.
    #[test]
    fn each_directory_s_entries_are_laid_in_their_order_or_reversed() {
        use atomos_modulekit::rootfs::{Entry, Rootfs};
        let mut image = Rootfs::new();
        for (path, entry) in [
            ("/b", Entry::directory(0o755)),
            ("/b/c", Entry::file("c", 0o644)),
            ("/b-x", Entry::file("x", 0o644)),
            ("/a", Entry::file("a", 0o644)),
        ] {
            image.put(path, entry).expect("put");
        }
        let laid = |laying| -> Vec<&str> {
            in_laying_order(&image, laying)
                .into_iter()
                .map(|(path, _)| path.as_str())
                .collect()
        };
        assert_eq!(laid(super::Laying::InOrder), ["a", "b", "b/c", "b-x"]);
        // Reversed, the root's entries are made `b-x`, then `b` (with
        // `b/c`, its parent first), then `a`: the other way round.
        assert_eq!(laid(super::Laying::Reversed), ["b-x", "b/c", "b", "a"]);
    }

    /// Verifies: a tree that cannot be read for the times it ships with is
    /// refused naming the path. Technique: error guessing, the tree gone.
    /// Oracle: the error's kind is the system's, its text starts with the
    /// path.
    #[test]
    fn a_tree_not_there_is_not_set_to_its_shipped_times_and_says_which() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-shipped-")
            .tempdir()
            .expect("a directory of the test's own");
        let gone = temporary.path().join("gone");
        let error = at_shipped_times(&gone).expect_err("nothing there to set");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        let said = atomos_error::said(&error);
        assert!(said.starts_with(&gone.display().to_string()), "{said}");
    }

    #[test]
    fn a_file_s_attributes_are_read_whole() {
        // A read that takes the question how long an answer is for a read of
        // nothing gives every attribute back empty -- a capability on a
        // binary included -- without an error.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-attributes-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = temporary.path().join("file");
        std::fs::write(&path, b"x").expect("a file");
        let set = atomos_syscall::fs::setxattr(&path, "user.atomos", &[1u8, 2, 3]);
        let read = attributes(&path, "file");
        if set.is_err() {
            // A filesystem without user attributes has nothing to read back.
            return;
        }
        assert_eq!(read.expect("read")["user.atomos"], [1, 2, 3]);
    }

    #[test]
    fn an_access_control_list_not_carried_is_said_with_its_kind_and_path() {
        assert_eq!(
            acl_dropped("system.posix_acl_access", "var/log/journal"),
            "an access control list was set on /var/log/journal, and is not in the image, \
             whose filesystem cannot carry one (Q-305)"
        );
        assert!(
            acl_dropped("system.posix_acl_default", "srv")
                .starts_with("a default access control list was set on /srv,")
        );
    }

    /// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_a_program_made_set_id_is_read_back_without_the_bits_and_said() {
        use std::os::unix::fs::PermissionsExt as _;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-set-id-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = |name: &str, mode: u32| {
            let path = temporary.path().join(name);
            if name.ends_with('/') {
                std::fs::create_dir(&path).expect("a directory");
            } else {
                std::fs::write(&path, b"ELF").expect("a file");
            }
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .expect("the owner may set it");
            read_entry(&path, name).expect("read").0.mode
        };
        assert_eq!(at("mount", 0o4755), 0o755);
        assert_eq!(at("chage", 0o2755), 0o755);
        assert_eq!(at("both", 0o6750), 0o750);
        assert_eq!(at("plain", 0o640), 0o640);
        assert_eq!(
            at("mail/", 0o2775),
            0o2775,
            "a directory hands down its group"
        );
        assert_eq!(
            set_id_dropped(0o4755, "usr/bin/mount"),
            "/usr/bin/mount is in the image without its set-user-ID bit, as no file of an image \
             raises a privilege (decision 0325)"
        );
        assert!(set_id_dropped(0o2755, "x").contains("without its set-group-ID bit,"));
        assert!(
            set_id_dropped(0o6755, "x").contains("without its set-user-ID and set-group-ID bits,")
        );
        assert_eq!(
            capability_dropped("usr/bin/fping"),
            "/usr/bin/fping is in the image without the capabilities a program set on it, as no \
             file of an image raises a privilege (decision 0325)"
        );
    }

    proptest::proptest! {
        // Fewer than the tier's count: each case makes files on disk and
        // sets their modes there, where the rule itself is asked of every
        // mode in memory (`unprivileged`).
        #![proptest_config(atomos_testkit::properties::with_cases(64))]

        /// Verifies: REQ-SEC-3. Technique: property-based, over any mode a
        /// program can leave on a file, a second name of it and a
        /// directory. Oracle: specification, against the mode on disk -- a
        /// file and its second name are read back without a bit of 6000 and
        /// with every other bit, a directory with its mode whole.
        #[test]
        fn any_mode_a_program_leaves_is_read_back_by_the_one_rule(
            file in 0u32..=0o7777,
            directory in 0u32..=0o7777,
        ) {
            use std::os::unix::fs::PermissionsExt as _;
            let temporary = tempfile::Builder::new()
                .prefix("atomos-any-mode-")
                .tempdir()
                .expect("a directory of the test's own");
            let (program, again, made) = (
                temporary.path().join("program"),
                temporary.path().join("again"),
                temporary.path().join("made"),
            );
            std::fs::write(&program, b"ELF").expect("a file");
            atomos_testkit::links::hard(&program, &again).expect("a second name");
            std::fs::create_dir(&made).expect("a directory");
            std::fs::set_permissions(&program, std::fs::Permissions::from_mode(file))
                .expect("the owner may set it");
            // Its owner keeps reading it, so that it can be taken away.
            std::fs::set_permissions(&made, std::fs::Permissions::from_mode(directory | 0o700))
                .expect("the owner may set it");
            // What the kernel kept: it takes set-group-ID off a file of a
            // group its owner is not in.
            let on_disk = |path: &std::path::Path| {
                std::fs::symlink_metadata(path).expect("there").permissions().mode() & 0o7777
            };
            let read = |path: &std::path::Path, name: &str| {
                read_entry(path, name).expect("read").0.mode
            };
            proptest::prop_assert_eq!(read(&program, "program"), on_disk(&program) & 0o1777);
            proptest::prop_assert_eq!(read(&again, "again"), on_disk(&again) & 0o1777);
            proptest::prop_assert_eq!(read(&made, "made"), on_disk(&made));
        }
    }

    /// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification --
    /// what [`read_entry`] says of a step's file.
    #[test]
    fn a_layer_s_path_is_held_as_a_step_s_file_and_what_it_loses_is_said() {
        let xattrs: std::collections::BTreeMap<String, Vec<u8>> = [
            ("security.capability", b"\x01".to_vec()),
            ("system.posix_acl_access", b"\x02".to_vec()),
            ("user.atomos", b"kept".to_vec()),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect();
        let (mode, kept, said) = held(0o4755, false, &xattrs, "usr/bin/ping");
        assert_eq!(mode, 0o755);
        assert_eq!(
            kept.keys().map(String::as_str).collect::<Vec<_>>(),
            ["user.atomos"]
        );
        assert_eq!(
            said,
            [
                set_id_dropped(0o4755, "usr/bin/ping"),
                capability_dropped("usr/bin/ping"),
                acl_dropped("system.posix_acl_access", "usr/bin/ping"),
            ]
        );
        let (mode, kept, said) = held(0o2775, true, &std::collections::BTreeMap::new(), "var/mail");
        assert_eq!((mode, kept.len(), said), (0o2775, 0, Vec::<String>::new()));
    }

    /// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification.
    #[test]
    fn what_a_path_carries_that_the_image_does_not_is_said_each_once() {
        let listed = [
            "user.atomos",
            "security.capability",
            "system.posix_acl_access",
            "security.selinux",
        ]
        .map(str::to_owned);
        assert_eq!(
            not_carried(&listed, "usr/bin/fping"),
            [
                capability_dropped("usr/bin/fping"),
                acl_dropped("system.posix_acl_access", "usr/bin/fping"),
            ]
        );
        assert_eq!(not_carried(&listed[..1], "x"), Vec::<String>::new());
    }

    /// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification.
    #[test]
    fn an_image_carries_user_attributes_and_no_capability_and_nothing_of_the_host() {
        // The host's are not settable without privileges, so this is where
        // the choice itself is held: a label or an ACL the build machine gave
        // a file it saw made is not the image's, and a capability raises a
        // privilege (decision 0325).
        assert!(carried("user.atomos"));
        for host in [
            "security.capability",
            "security.selinux",
            "security.ima",
            "system.posix_acl_access",
            "system.posix_acl_default",
            "trusted.overlay.opaque",
            "user.overlay.opaque",
            "user.overlay.impure",
        ] {
            assert!(!carried(host), "{host}");
        }
    }

    mod inside {
        //! What runs only inside the sandbox, where a test's coverage cannot be
        //! written back out: asked here, of a directory of a test's own.

        use std::collections::BTreeMap;
        use std::fs;
        use std::os::unix::fs::PermissionsExt as _;

        use atomos_modulekit::rootfs::Owner;

        use crate::sandbox::tree::{Belongs, belong, on_every_core};

        #[test]
        #[should_panic(expected = "the second item")]
        fn a_panic_on_one_core_is_the_caller_s_panic() {
            // Not swallowed, and not turned into another: the work's own.
            let _ = on_every_core(&[1, 2, 3], |item| {
                assert_ne!(*item, 2, "the second item");
            });
        }

        #[test]
        fn a_path_given_no_mode_keeps_its_own_and_one_given_an_attribute_it_cannot_take_says_so() {
            let temporary = tempfile::Builder::new()
                .prefix("atomos-belong-")
                .tempdir()
                .expect("a directory of the test's own");
            let at = temporary.path();
            fs::write(at.join("file"), b"x").expect("a file");
            fs::set_permissions(at.join("file"), fs::Permissions::from_mode(0o640))
                .expect("a mode");
            // Given to whoever runs the test, the one owner it may give a file
            // outside a namespace.
            let us = Owner::user(
                atomos_syscall::process::getuid().as_raw(),
                atomos_syscall::process::getgid().as_raw(),
            );
            let given = |xattrs: BTreeMap<String, Vec<u8>>| Belongs {
                path: "file".to_owned(),
                owner: us,
                mode: None,
                xattrs,
            };
            let kept = belong(at, &given(BTreeMap::new()))
                .and_then(|()| fs::metadata(at.join("file")))
                .map(|metadata| metadata.permissions().mode() & 0o7777);
            // A namespace no filesystem has: refused, and the path named.
            let refused = belong(
                at,
                &given(BTreeMap::from([("nonsense.atomos".to_owned(), vec![1])])),
            );
            assert_eq!(kept.expect("given"), 0o640);
            let said = refused.expect_err("no such namespace").to_string();
            assert!(said.starts_with("/file: "), "{said}");
        }
    }

    /// The variable naming the tree whose overlay the test below lays in a
    /// user and mount namespace of its own: set, this test is that process.
    const HELD_TREE: &str = "ATOMOS_ENGINE_HELD_TREE";

    /// The test that lays the overlay, by its name in this binary.
    const LAYING: &str =
        "sandbox::tree::tests::the_overlay_of_a_held_tree_is_laid_only_where_it_is_asked_to";

    #[test]
    fn the_overlay_of_a_held_tree_is_laid_only_where_it_is_asked_to() {
        let Some(root) = std::env::var_os(HELD_TREE) else {
            return;
        };
        let root = std::path::PathBuf::from(root);
        // A room of its own for the upper layer, as every run's (Q-308).
        let given = super::super::room::Given::read(&super::super::room::written(
            atomos_modulekit::room::Room::mebibytes(64, 4096),
        ))
        .expect("a room");
        let merged = super::super::mounts::lay_the_overlay(&root, given).expect("the overlay laid");
        let started = atomos_testkit::run::Run::new(merged.join("program"))
            .output()
            .unwrap_or_else(|refused| {
                panic!(
                    "this kernel refuses to start, through the sandbox's overlay, a file of \
                     its lower layer that another process holds open for writing ({}): the \
                     tree's leaves, written in the build process while its other threads may \
                     fork, are to be written by a process of their own (write_leaves; \
                     CONTRIBUTING.md section 5d, rule 36; measurement 0242)",
                    atomos_error::said(&refused)
                )
            });
        assert!(started.status.success(), "{}", started.status);
        // Taken down, so that the test's directory can go: the overlay,
        // then the tmpfs its upper layer and its work directory are on
        // (Q-308), which takes them with it.
        atomos_syscall::mount::unmount(&merged, atomos_syscall::mount::UnmountFlags::DETACH)
            .expect("the overlay taken down");
        atomos_syscall::mount::unmount(
            root.join(super::super::LAYER),
            atomos_syscall::mount::UnmountFlags::DETACH,
        )
        .expect("its upper layer taken down");
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's log or fixture appended: no state of a machine (§5d rule 52)"
    )]
    fn a_file_of_the_tree_held_open_for_writing_starts_through_the_sandbox_s_overlay() {
        // `write_leaves` writes the tree in the build process, whose other
        // threads may fork meanwhile -- two sandboxes of one test process --
        // so a fork may still hold one of its files open for writing when a
        // program of it is started. It starts all the same: a program is
        // started only through the overlay laid over the tree, and a writer
        // of a lower layer's file does not make the overlay's file busy
        // (measurement 0242). Shown by the sandbox's own `lay_the_overlay`,
        // its options and all, in a user and mount namespace of the test's
        // own, the file held open for writing by this process meanwhile.
        let root = tempfile::Builder::new()
            .prefix("atomos-held-tree-")
            .tempdir()
            .expect("a directory of the test's own");
        std::fs::create_dir(root.path().join(super::super::BASE)).expect("the lower layer");
        let program = root.path().join(super::super::BASE).join("program");
        atomos_testkit::executable::write(&program, b"#!/bin/sh\nexit 0\n", 0o755);
        let held = std::fs::OpenOptions::new()
            .append(true)
            .open(&program)
            .expect("held open for writing");
        // Held, the file itself is busy: the writer is in force.
        let refused = atomos_testkit::run::Run::new(&program)
            .output()
            .expect_err("busy while it is held");
        assert!(
            atomos_error::said(&refused).contains("Text file busy"),
            "{}",
            atomos_error::said(&refused)
        );
        let inside = atomos_testkit::run::Run::new("/usr/bin/unshare")
            .args(["--user", "--map-root-user", "--mount", "--"])
            .args([std::env::current_exe().expect("this test").into_os_string()])
            .args(["--exact", LAYING, "--test-threads=1", "--nocapture"])
            .env(HELD_TREE, root.path())
            .output()
            .expect("the inside ran");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&inside.stdout),
            String::from_utf8_lossy(&inside.stderr)
        );
        assert!(inside.status.success(), "{}\n{said}", inside.status);
        assert!(said.contains("test result: ok. 1 passed"), "{said}");
        drop(held);
    }
}
