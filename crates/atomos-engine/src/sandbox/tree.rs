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
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut entries = Vec::new();
        let mut at = 0usize;

        let take = |at: &mut usize, count: usize| -> io::Result<&[u8]> {
            let end = at.checked_add(count).ok_or_else(truncated)?;
            let slice = bytes.get(*at..end).ok_or_else(truncated)?;
            *at = end;
            Ok(slice)
        };
        let length = |at: &mut usize| -> io::Result<usize> {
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
                scope.spawn(move || {
                    (first..items.len())
                        .step_by(cores)
                        .map(|index| (index, work(&items[index])))
                        .collect::<Vec<_>>()
                })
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
pub fn materialise(image: &Rootfs, root: &Path) -> io::Result<Manifest> {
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
        fs::hard_link(root.join(to), &target).map_err(at(path))?;
    }
    Ok(manifest)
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
pub(super) fn write_leaves(root: &Path, leaves: &[(&String, Leaf<'_>)]) -> io::Result<()> {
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
pub fn take_ownership(root: &Path, manifest: &Manifest) -> io::Result<()> {
    // Each path on its own, every core at once: one path's owner, mode and
    // attributes are still set in that order, by one thread.
    on_every_core(&manifest.entries, |belongs| belong(root, belongs))
        .into_iter()
        .collect()
}

/// One path given to whom the manifest says.
pub(super) fn belong(root: &Path, belongs: &Belongs) -> io::Result<()> {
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
pub fn read_upper(upper: &Path, lower: &Path) -> io::Result<Changes> {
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
            if whiteout(&metadata) {
                gone.push(relative);
                continue;
            }
            if metadata.is_dir() {
                if opaque(&path).map_err(at(&relative))? {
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
fn opaque(path: &Path) -> io::Result<bool> {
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
fn hidden(upper: &Path, lower: &Path, relative: &str, gone: &mut Vec<String>) -> io::Result<()> {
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

/// Take everything out of a directory, leaving the directory.
///
/// `remove_dir_all` on the directory a process is standing in is refused, and
/// after `pivot_root` that is the only directory there is. Its contents, then:
/// every file on every core, and the directories after them, deepest first, a
/// level at a time -- a tree is tens of thousands of names, and taking them
/// away one after another was as long as writing them ([measurement 0020]).
///
/// [measurement 0020]: ../../../../docs/measurements/0020-the-tree-on-every-core.md
///
/// # Errors
///
/// [`io::Error`] from the first thing that could not be taken away.
pub(crate) fn empty(directory: &Path) -> io::Result<()> {
    let mut files = Vec::new();
    let mut directories: Vec<(usize, PathBuf)> = Vec::new();
    let mut pending = vec![(1, directory.to_path_buf())];
    while let Some((depth, here)) = pending.pop() {
        for child in fs::read_dir(&here)? {
            let child = child?;
            // Not followed: a link is taken away as itself.
            if child.file_type()?.is_dir() {
                pending.push((depth + 1, child.path()));
                directories.push((depth, child.path()));
            } else {
                files.push(child.path());
            }
        }
    }
    on_every_core(&files, |file| fs::remove_file(file))
        .into_iter()
        .collect::<io::Result<()>>()?;
    directories.sort_by_key(|(depth, _)| std::cmp::Reverse(*depth));
    for level in directories.chunk_by(|(one, _), (other, _)| one == other) {
        on_every_core(level, |(_, directory)| fs::remove_dir(directory))
            .into_iter()
            .collect::<io::Result<()>>()?;
    }
    Ok(())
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
fn text(raw: std::ffi::OsString, within: &str, what: &str) -> io::Result<String> {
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
fn read_entry(path: &Path, relative: &str) -> io::Result<(Entry, Option<(u64, u64)>)> {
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
fn attributes(path: &Path, relative: &str) -> io::Result<BTreeMap<String, Vec<u8>>> {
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
    use proptest::prelude::ProptestConfig;

    use super::{
        acl_dropped, attributes, capability_dropped, carried, held, not_carried, read_entry,
        set_id_dropped,
    };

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
        #![proptest_config(ProptestConfig::with_cases(64))]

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
            std::fs::hard_link(&program, &again).expect("a second name");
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

        use crate::sandbox::tree::{Belongs, belong, empty, on_every_core};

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

        #[test]
        fn emptying_stops_at_the_first_thing_it_cannot_take_away() {
            let temporary = tempfile::Builder::new()
                .prefix("atomos-unemptied-")
                .tempdir()
                .expect("a directory of the test's own");
            let at = temporary.path();
            // A file in a directory nobody may change, and then a directory in
            // one: each refused, and said.
            for inside in ["file", "directory"] {
                fs::create_dir_all(at.join("shut")).expect("directories");
                if inside == "file" {
                    fs::write(at.join("shut/file"), b"x").expect("a file");
                } else {
                    fs::create_dir(at.join("shut/directory")).expect("a directory");
                }
                fs::set_permissions(at.join("shut"), fs::Permissions::from_mode(0o500))
                    .expect("shut");
                let emptied = empty(at);
                fs::set_permissions(at.join("shut"), fs::Permissions::from_mode(0o700))
                    .expect("open again");
                let _ = fs::remove_dir_all(at.join("shut"));
                assert_eq!(
                    emptied.expect_err(inside).kind(),
                    std::io::ErrorKind::PermissionDenied,
                    "{inside}"
                );
            }
        }

        #[test]
        fn emptying_takes_everything_and_follows_no_link_out() {
            let temporary = tempfile::Builder::new()
                .prefix("atomos-empty-")
                .tempdir()
                .expect("a directory of the test's own");
            let at = temporary.path();
            let temporary_outside = tempfile::Builder::new()
                .prefix("atomos-kept-")
                .tempdir()
                .expect("a directory outside");
            let outside = temporary_outside.path();
            fs::create_dir_all(at.join("usr/lib/deep/er")).expect("directories");
            fs::write(outside.join("precious"), b"stays").expect("a file outside");
            fs::write(at.join("usr/lib/deep/er/file"), b"x").expect("a file");
            fs::write(at.join("top"), b"x").expect("a file");
            std::os::unix::fs::symlink(outside, at.join("usr/elsewhere")).expect("a link out");
            std::os::unix::fs::symlink("/nonexistent", at.join("dangling")).expect("a link");

            empty(at).expect("emptied");
            let left: Vec<_> = fs::read_dir(at).expect("still there").collect();
            let kept = fs::read(outside.join("precious"));
            assert!(left.is_empty(), "{left:?}");
            assert_eq!(kept.expect("what a link pointed at"), b"stays");
        }
    }
}
