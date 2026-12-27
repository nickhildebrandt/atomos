// SPDX-License-Identifier: GPL-3.0-or-later

//! A tree of files in a directory of the test's own: laid out from a list,
//! and read back whole -- each name's kind, content or link target,
//! permission bits and time of modification to the nanosecond -- so that
//! two trees are compared as values.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use atomos_files_model::operation::TEMPORARY_PREFIX;
use proptest::prelude::{Just, Strategy, any};

/// A directory of the test's own (§5d rule 31).
pub(crate) fn scratch() -> Scratch {
    Scratch(
        tempfile::Builder::new()
            .prefix("files-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    )
}

/// A directory of a test's own, removed once dropped whatever its folders'
/// permission bits, and however the test ended: a folder a test closed to
/// its owner is opened again first, so that no test leaves a tree behind
/// that its owner cannot remove.
pub(crate) struct Scratch(pub(crate) tempfile::TempDir);

impl Scratch {
    /// Where the directory is.
    pub(crate) fn path(&self) -> &Path {
        self.0.path()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        opened(self.0.path());
    }
}

/// Opens `folder` and every folder below it to its owner, each before it is
/// read: a folder closed to listing is listed once opened. What cannot be
/// opened is left to the removal, which says nothing of it either.
fn opened(folder: &Path) {
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: a folder of the test's own scratch tree, opened for removal"
    )]
    let _ = fs::set_permissions(folder, fs::Permissions::from_mode(0o700));
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            opened(&entry.path());
        }
    }
}

/// What a test's failure says of an error: all of it.
pub(crate) fn said(error: &dyn std::error::Error) -> String {
    atomos_error::said(error)
}

/// What `result` holds, or the test fails saying why, all of it.
pub(crate) fn sure<T, E: std::error::Error>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// One thing to lay out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Node {
    /// A file, its content and permission bits.
    File(Vec<u8>, u32),
    /// A folder and its permission bits, set once what is in it is laid
    /// out.
    Folder(u32),
    /// A symbolic link and its target.
    Link(Vec<u8>),
}

/// One thing read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Shot {
    /// A file's content, a link's target, nothing for a folder.
    pub(crate) content: Option<Vec<u8>>,
    /// Whether it is a folder, a link, or a file.
    pub(crate) kind: &'static str,
    /// Its permission bits, nought for a link.
    pub(crate) mode: u32,
    /// Its time of modification, seconds and nanoseconds.
    pub(crate) modified: (i64, i64),
}

/// Lays `nodes` out under `root`, each path relative to it, folders on the
/// way made; each gets the time of modification `1_600_000_000 + its
/// index` seconds and `index` nanoseconds, folders last, so that times are
/// told apart. A folder's bits are set after everything is laid out.
pub(crate) fn lay_out(root: &Path, nodes: &[(&str, Node)]) {
    let mut folders = Vec::new();
    for (index, (name, node)) in nodes.iter().enumerate() {
        let path = root.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap_or_else(|error| panic!("{}", said(&error)));
        }
        match node {
            Node::File(content, mode) => {
                fs::write(&path, content).unwrap_or_else(|error| panic!("{}", said(&error)));
                #[expect(
                    clippy::disallowed_methods,
                    reason = "made here: the file just laid out gets its bits"
                )]
                fs::set_permissions(&path, fs::Permissions::from_mode(*mode))
                    .unwrap_or_else(|error| panic!("{}", said(&error)));
            }
            Node::Folder(mode) => {
                fs::create_dir_all(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
                folders.push((path.clone(), *mode));
            }
            Node::Link(target) => {
                std::os::unix::fs::symlink(Path::new(std::ffi::OsStr::from_bytes(target)), &path)
                    .unwrap_or_else(|error| panic!("{}", said(&error)));
            }
        }
        touched(&path, index);
    }
    // The deepest first, so that a read-only folder is set after what is
    // in it, and each folder's time after its children changed it.
    folders.sort_by_key(|(path, _)| std::cmp::Reverse(path.components().count()));
    for (index, (path, mode)) in folders.iter().enumerate() {
        touched(path, nodes.len() + index);
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the folder laid out above gets its bits"
        )]
        fs::set_permissions(path, fs::Permissions::from_mode(*mode))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
}

/// Sets the time of modification of `path`, a link's own, by `index`.
fn touched(path: &Path, index: usize) {
    let index = i64::try_from(index).unwrap_or(0);
    let time = filetime(1_600_000_000 + index, index);
    let times = atomos_syscall::fs::Timestamps {
        last_access: time,
        last_modification: time,
    };
    atomos_syscall::fs::utimensat(
        atomos_syscall::fs::CWD,
        path,
        &times,
        atomos_syscall::fs::AtFlags::SYMLINK_NOFOLLOW,
    )
    .unwrap_or_else(|error| panic!("{}", said(&std::io::Error::from(error))));
}

/// A time of `seconds` and `nanoseconds`.
fn filetime(seconds: i64, nanoseconds: i64) -> atomos_syscall::time::Timespec {
    atomos_syscall::time::Timespec {
        tv_sec: seconds,
        tv_nsec: nanoseconds,
    }
}

/// Everything under `root`, by its path relative to `root`, `root` itself
/// left out.
pub(crate) fn snapshot(root: &Path) -> BTreeMap<PathBuf, Shot> {
    let mut found = BTreeMap::new();
    walk(root, root, &mut found);
    found
}

/// What `path`, under `root`, is.
pub(crate) fn shot(path: &Path) -> Shot {
    let metadata = fs::symlink_metadata(path).unwrap_or_else(|error| panic!("{}", said(&error)));
    let modified = (metadata.mtime(), metadata.mtime_nsec());
    if metadata.is_symlink() {
        let target = fs::read_link(path).unwrap_or_else(|error| panic!("{}", said(&error)));
        Shot {
            content: Some(target.into_os_string().into_encoded_bytes()),
            kind: "link",
            mode: 0,
            modified,
        }
    } else if metadata.is_dir() {
        Shot {
            content: None,
            kind: "folder",
            mode: metadata.mode() & 0o7777,
            modified,
        }
    } else {
        // A pipe is never read: nobody writes to it.
        let file = metadata.is_file();
        Shot {
            content: file.then(|| fs::read(path).ok()).flatten(),
            kind: if file { "file" } else { "special" },
            mode: metadata.mode() & 0o7777,
            modified,
        }
    }
}

/// Adds what `folder` holds to `found`.
fn walk(root: &Path, folder: &Path, found: &mut BTreeMap<PathBuf, Shot>) {
    for child in fs::read_dir(folder).unwrap_or_else(|error| panic!("{}", said(&error))) {
        let child = child
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .path();
        let relative = child.strip_prefix(root).unwrap_or(&child).to_owned();
        let shot = shot(&child);
        let folder = shot.kind == "folder";
        found.insert(relative, shot);
        if folder {
            walk(root, &child, found);
        }
    }
}

/// The hidden copies under `root` a copy left: none, after any copy.
pub(crate) fn temporaries(root: &Path) -> Vec<PathBuf> {
    snapshot(root)
        .into_keys()
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with(TEMPORARY_PREFIX))
        })
        .collect()
}

/// Makes every folder under `root`, and `root`, writable for its owner, so
/// that a test reads and changes again what it closed; its removal opens
/// them itself ([`Scratch`]).
pub(crate) fn writable(root: &Path) {
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch tree, opened again"
    )]
    let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o700));
    for (path, shot) in snapshot(root) {
        if shot.kind == "folder" {
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: a folder of the test's own scratch tree, opened again"
            )]
            fs::set_permissions(root.join(path), fs::Permissions::from_mode(0o700))
                .unwrap_or_else(|error| panic!("{}", said(&error)));
        }
    }
}

/// A small tree: up to eight names of a few letters, files and folders and
/// links, a file's content and bits; read-only folders where `read_only`,
/// which a move to another folder cannot rename (rename(2) writes their
/// `..`).
pub(crate) fn small_tree(read_only: bool) -> impl Strategy<Value = Vec<(String, Node)>> {
    let folder = if read_only { 0o555_u32 } else { 0o755 };
    let node = proptest::prop_oneof![
        (
            proptest::collection::vec(any::<u8>(), 0..64),
            proptest::prop_oneof![Just(0o644_u32), Just(0o600), Just(0o755), Just(0o444)]
        )
            .prop_map(|(content, mode)| Node::File(content, mode)),
        proptest::prop_oneof![Just(0o755_u32), Just(0o700), Just(folder)].prop_map(Node::Folder),
        "[a-c]{1,3}".prop_map(|target| Node::Link(target.into_bytes())),
    ];
    proptest::collection::btree_map("[a-c]{1,2}(/[a-c]{1,2}){0,2}", node, 1..8).prop_map(|nodes| {
        let names: Vec<(String, bool)> = nodes
            .iter()
            .map(|(name, node)| (name.clone(), matches!(node, Node::Folder(_))))
            .collect();
        // A name that is a file or a link holds nothing below it: a name
        // below one is dropped, and so is a file with names below it.
        nodes
            .into_iter()
            .filter(|(name, node)| {
                let below_leaf = names
                    .iter()
                    .any(|(other, folder)| !folder && name.starts_with(&format!("{other}/")));
                let holds = names
                    .iter()
                    .any(|(other, _)| other.starts_with(&format!("{name}/")));
                !below_leaf && (matches!(node, Node::Folder(_)) || !holds)
            })
            .collect()
    })
}

/// Lays `tree` out under `root/source`, and `root/to` beside it holding
/// `existing`.
pub(crate) fn laid(root: &Path, tree: &[(String, Node)], existing: &[(String, Node)]) {
    let mut nodes: Vec<(String, Node)> = tree
        .iter()
        .map(|(name, node)| (format!("source/{name}"), node.clone()))
        .collect();
    nodes.extend(
        existing
            .iter()
            .map(|(name, node)| (format!("to/{name}"), node.clone())),
    );
    nodes.push(("source".to_owned(), Node::Folder(0o755)));
    nodes.push(("to".to_owned(), Node::Folder(0o755)));
    let borrowed: Vec<(&str, Node)> = nodes
        .iter()
        .map(|(name, node)| (name.as_str(), node.clone()))
        .collect();
    lay_out(root, &borrowed);
}

/// The top-level names of `tree`.
pub(crate) fn tops(root: &Path, tree: &[(String, Node)]) -> Vec<PathBuf> {
    let mut tops: Vec<PathBuf> = tree
        .iter()
        .map(|(name, _)| {
            root.join("source")
                .join(name.split('/').next().unwrap_or_default())
        })
        .collect();
    tops.sort();
    tops.dedup();
    tops
}
