// SPDX-License-Identifier: Apache-2.0

//! Writing the image out, and reading what came back.
//!
//! The two ends of the sandbox's boundary. The builder writes the tree as
//! **itself** — it has no privilege and cannot do otherwise — and hands over a
//! manifest saying who each path should belong to. Inside the sandbox that
//! manifest is applied, because there the builder *is* root; what runs sees a
//! root filesystem with the ownership the image describes.
//!
//! Coming back the other way, the sandbox reads the whole tree and writes it
//! as a layer. The whole tree, not what changed: after a package installs, the
//! tree is the new truth, and a diff would be a second opinion about it.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use atomos_modulekit::Rootfs;
use atomos_modulekit::rootfs::{Content, Entry, Owner};

/// What the builder could not put on the files it wrote.
///
/// Ownership and extended attributes, by path — and the mode, which the builder
/// *did* apply and which has to be applied again afterwards. `chown(2)` clears
/// the set-user-ID and set-group-ID bits of every file it touches, whatever
/// privilege the caller has, so a tree written and then given away comes back
/// with `su`, `mount` and `passwd` no longer setuid. That is silent, it happened
/// on every build that installed anything, and it is the reason the mode is in
/// here.
#[derive(Debug, Default, PartialEq, Eq)]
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
    /// The mode to set again after the ownership, or `None` for a symbolic
    /// link — whose mode means nothing and whose `chmod` would follow it.
    pub mode: Option<u32>,
    /// What the builder could not set, above all a binary's capabilities.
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

/// Write the image into a directory, as whoever is running.
///
/// Answers the manifest of everything it could not apply.
///
/// # Errors
///
/// [`io::Error`], from the first path that could not be written, naming it.
pub fn materialise(image: &Rootfs, root: &Path) -> io::Result<Manifest> {
    fs::create_dir_all(root)?;
    let mut manifest = Manifest::default();
    // A hard link is another name for a file that has to exist already, and
    // the file is not always earlier in path order -- `usr/bin/other` sorts
    // before `usr/bin/thing`. So they are made afterwards, when everything
    // they could name is there.
    let mut links: Vec<(&String, &String)> = Vec::new();

    // Otherwise in path order, so a directory exists before what goes in it:
    // the image keeps its entries sorted and a parent sorts before its
    // children.
    for (path, entry) in image.entries() {
        let target = root.join(path);
        match &entry.content {
            Content::Directory => {
                fs::create_dir_all(&target).map_err(at(path))?;
                fs::set_permissions(&target, fs::Permissions::from_mode(entry.mode))
                    .map_err(at(path))?;
            }
            Content::File(contents) => {
                fs::write(&target, contents).map_err(at(path))?;
                fs::set_permissions(&target, fs::Permissions::from_mode(entry.mode))
                    .map_err(at(path))?;
            }
            Content::Symlink(to) => {
                // Replaced rather than added to: a second run over the same
                // work directory is a run, not a failure.
                let _ = fs::remove_file(&target);
                std::os::unix::fs::symlink(to, &target).map_err(at(path))?;
            }
            Content::HardLink(to) => links.push((path, to)),
        }
        manifest.entries.push(Belongs {
            path: path.clone(),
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
        });
    }

    for (path, to) in links {
        let target = root.join(path);
        let _ = fs::remove_file(&target);
        fs::hard_link(root.join(to), &target).map_err(at(path))?;
    }
    Ok(manifest)
}

/// Apply what only the inside of the sandbox can: ownership and attributes.
///
/// # Errors
///
/// [`io::Error`], naming the path -- every path in the manifest was written by
/// [`materialise`] moments earlier, so a failure here is the sandbox not
/// being what it was supposed to be.
pub fn take_ownership(root: &Path, manifest: &Manifest) -> io::Result<()> {
    for belongs in &manifest.entries {
        let target = root.join(&belongs.path);
        // Never follows a link: the link's own ownership is what a root
        // filesystem records, and following one would give away the ownership
        // of whatever it points at.
        let at = at(&belongs.path);
        std::os::unix::fs::lchown(&target, Some(belongs.owner.uid), Some(belongs.owner.gid))
            .map_err(&at)?;

        // And the mode *after* it. `chown(2)` clears set-user-ID and
        // set-group-ID on every file it touches -- the kernel asks for it
        // unconditionally for anything that is not a directory -- so a tree
        // written and then given away loses every setuid bit the base image
        // had. `su`, `mount` and `passwd` came back as 0755 on every build that
        // installed a package, and nothing said so.
        if let Some(mode) = belongs.mode {
            fs::set_permissions(&target, fs::Permissions::from_mode(mode)).map_err(&at)?;
        }

        for (name, value) in &belongs.xattrs {
            // A capability on a binary is the case that matters, and setting
            // one needs CAP_SETFCAP -- which is exactly what being root inside
            // this namespace is for. After the mode, because a mode is a thing
            // the kernel may take a privilege away for and an attribute is not.
            // On the path itself, like the owner: this runs before the root
            // is changed, and followed, an absolute link would put the
            // attribute on the build machine's file.
            rustix::fs::lsetxattr(&target, name, value, rustix::fs::XattrFlags::empty())
                .map_err(|error| at(io::Error::from(error)))?;
        }
    }
    Ok(())
}

/// Read a whole tree back as an image.
///
/// Called inside the sandbox, where the ownership on disk is the ownership the
/// image means. `skip` names the paths that are mounts rather than contents —
/// `/proc` and its kind. **The directory stays and its contents do not**: a
/// root filesystem needs somewhere to mount them, and what was in it belonged
/// to the machine the build ran on.
///
/// # Errors
///
/// [`io::Error`] from the first path that could not be read, naming it.
pub fn collect(root: &Path, skip: &[&str]) -> io::Result<Rootfs> {
    // Every path first, and then read in path order -- the order the image
    // keeps them in -- so that of two names for one inode the file is the one
    // that sorts first, and the hard link never names something that comes
    // after it (§13).
    let mut found: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut pending = vec![(String::new(), root.to_path_buf())];
    while let Some((prefix, directory)) = pending.pop() {
        let at = at(&prefix);
        for child in fs::read_dir(&directory).map_err(&at)? {
            let child = child.map_err(&at)?;
            let name = text(child.file_name(), &prefix, "a name")?;
            let relative = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            // A mount point is kept and not descended into.
            if child.file_type().map_err(&at)?.is_dir() && !skip.contains(&relative.as_str()) {
                pending.push((relative.clone(), child.path()));
            }
            found.insert(relative, child.path());
        }
    }

    let mut inodes: BTreeMap<(u64, u64), String> = BTreeMap::new();
    let mut entries: BTreeMap<String, Entry> = BTreeMap::new();
    for (relative, path) in found {
        let entry = read_entry(&path, &relative, &mut inodes).map_err(at(&relative))?;
        entries.insert(relative, entry);
    }
    // What came back is the sandbox's own filesystem, walked without
    // following a link, so nothing in it is below one; held to the rule
    // anyway, because it is what the next step writes out again.
    Rootfs::seeded(entries).map_err(io::Error::other)
}

/// An error, said about the image path it happened at: a tree is a hundred
/// thousand paths, and "No such file or directory" alone does not say which.
fn at(path: &str) -> impl Fn(io::Error) -> io::Error + '_ {
    move |error| io::Error::new(error.kind(), format!("/{path}: {error}"))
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

/// One thing on disk, as the image would hold it.
fn read_entry(
    path: &Path,
    relative: &str,
    inodes: &mut BTreeMap<(u64, u64), String>,
) -> io::Result<Entry> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = path.symlink_metadata()?;
    let owner = Owner::user(metadata.uid(), metadata.gid());
    let mode = metadata.mode() & 0o7777;

    if metadata.is_symlink() {
        let to = text(fs::read_link(path)?.into_os_string(), relative, "a link to")?;
        return Ok(Entry {
            content: Content::Symlink(to),
            mode,
            owner,
            xattrs: BTreeMap::new(),
        });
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

    let xattrs = attributes(path)?;
    if metadata.is_dir() {
        return Ok(Entry {
            content: Content::Directory,
            mode,
            owner,
            xattrs,
        });
    }

    // A file with more than one name is a hard link, and which name is the
    // file is decided by which one was read first -- the tree is read in path
    // order, so that is the first in it (§13).
    if metadata.nlink() > 1 {
        let key = (metadata.dev(), metadata.ino());
        if let Some(first) = inodes.get(&key) {
            return Ok(Entry {
                content: Content::HardLink(first.clone()),
                mode,
                owner,
                xattrs,
            });
        }
        inodes.insert(key, relative.to_owned());
    }

    Ok(Entry {
        content: Content::File(fs::read(path)?),
        mode,
        owner,
        xattrs,
    })
}

/// The extended attributes an image carries: a file's capabilities, which a
/// maintainer script sets with `setcap`, and the `user.` namespace, which is
/// anybody's to set.
///
/// Everything else on a path out here is the build machine's rather than the
/// image's — an `SELinux` label the host's policy gave every file it saw made,
/// an IMA hash, a default ACL inherited from the cache directory — and taken
/// along it would make the image depend on where it was built (§13).
fn carried(name: &str) -> bool {
    name == "security.capability" || name.starts_with("user.")
}

/// Of these attributes, the ones an image carries.
pub(crate) fn kept(xattrs: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, Vec<u8>> {
    xattrs
        .iter()
        .filter(|(name, _)| carried(name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

/// The extended attributes on a path, by name, the ones an image carries.
///
/// Asked how long each answer is before it is read, rather than read into a
/// buffer that might be too small: nothing else is running against this tree,
/// so the second call sees what the first one measured, and the alternative is
/// a guess with a retry behind it.
fn attributes(path: &Path) -> io::Result<BTreeMap<String, Vec<u8>>> {
    let wanted = rustix::fs::listxattr(path, &mut [0u8; 0])?;
    if wanted == 0 {
        return Ok(BTreeMap::new());
    }

    let mut names = vec![0u8; wanted];
    let length = rustix::fs::listxattr(path, &mut names)?;
    let mut out = BTreeMap::new();

    let kept = names[..length]
        .split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .filter(|name| carried(name));
    for name in kept {
        let wanted = rustix::fs::getxattr(path, name.as_str(), &mut [0u8; 0])?;
        let mut value = vec![0u8; wanted];
        let length = rustix::fs::getxattr(path, name.as_str(), &mut value)?;
        value.truncate(length);
        out.insert(name, value);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::carried;

    #[test]
    fn an_image_carries_capabilities_and_user_attributes_and_nothing_of_the_host() {
        // The host's are not settable without privileges, so this is where
        // the choice itself is held: a label or an ACL the build machine gave
        // a file it saw made is not the image's.
        assert!(carried("security.capability"));
        assert!(carried("user.atomos"));
        for host in [
            "security.selinux",
            "security.ima",
            "system.posix_acl_access",
            "system.posix_acl_default",
            "trusted.overlay.opaque",
        ] {
            assert!(!carried(host), "{host}");
        }
    }
}
