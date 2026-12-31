// SPDX-License-Identifier: GPL-3.0-or-later

//! What the tests of the engine with its reader share: a directory of the
//! test's own, a tree of files laid out and read back, archives opened --
//! by this crate's reader, the program cargo built for the tests -- and
//! made with the engine's defaults, and archives made by hand.

#![allow(
    dead_code,
    reason = "every test binary compiles all of this, and only some use all of it"
)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use atomos_archive::name::{Bounds, Form, Name};
use atomos_archive::{tar, zip};
use atomos_archive_manager_model::codec::Level;
use atomos_archive_manager_model::control::{Control, Limits};
use atomos_archive_manager_model::format::Format;
use atomos_archive_manager_model::protocol::Answer;
use atomos_archive_manager_model::reading::{self, Archive, Reader};
use atomos_archive_manager_model::sources;
use atomos_archive_manager_model::time::Utc;
use atomos_archive_manager_model::writing;
use atomos_syscall::mount::MountPropagationFlags;
use atomos_syscall_process::thread::UnshareFlags;

/// A directory of the test's own (§5d rule 31).
pub(crate) fn scratch() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("archive-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// This process, which has no other thread yet, given a user namespace in
/// which it keeps its user and group, mapped to themselves, and a mount
/// namespace of its own, every mount in it private: a file system it mounts
/// there is seen by it and its children alone, and ends with the last of
/// them. Its capabilities in the new namespace are its own and go with it;
/// a program it starts, the reader among them, starts without any, as the
/// gates and a person's session start it (`user_namespaces(7)`: a process
/// whose user is not the namespace's root loses them at `execve`). The
/// kernel requires the process to have one thread (`unshare(2)`), so a
/// target of `harness = false` calls this from `main`, before its harness
/// starts any.
pub(crate) fn namespaces() -> Result<(), String> {
    let (user, group) = (
        atomos_syscall::process::geteuid().as_raw(),
        atomos_syscall::process::getegid().as_raw(),
    );
    atomos_syscall_process::thread::unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNS)
        .map_err(|errno| format!("unshare: {}", said(&errno)))?;
    for (file, written) in [
        ("/proc/self/setgroups", "deny".to_owned()),
        ("/proc/self/uid_map", format!("{user} {user} 1")),
        ("/proc/self/gid_map", format!("{group} {group} 1")),
    ] {
        fs::write(file, written).map_err(|error| format!("{file}: {}", said(&error)))?;
    }
    atomos_syscall::mount::mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .map_err(|errno| format!("/ made private: {}", said(&errno)))
}

/// What a test's failure says of an error: all of it.
pub(crate) fn said(error: &dyn std::error::Error) -> String {
    atomos_error::said(error)
}

/// One thing in a tree: a file's content, a folder, or a link's target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Node {
    /// A file and its content.
    File(Vec<u8>),
    /// A folder.
    Folder,
    /// A symbolic link and its target.
    Link(Vec<u8>),
}

/// Lays `nodes` out under `root`: a name ending in `/` a folder, a target
/// after `->` a link.
pub(crate) fn lay_out(root: &Path, nodes: &[(&str, &str)]) {
    for (name, content) in nodes {
        let path = root.join(name.trim_end_matches('/'));
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap_or_else(|error| panic!("{}", said(&error)));
        }
        if name.ends_with('/') {
            fs::create_dir_all(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
        } else if let Some(target) = content.strip_prefix("-> ") {
            std::os::unix::fs::symlink(target, &path)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
        } else {
            fs::write(&path, content).unwrap_or_else(|error| panic!("{}", said(&error)));
        }
    }
}

/// Everything under `root`, by its path relative to `root`.
pub(crate) fn tree(root: &Path) -> BTreeMap<String, Node> {
    let mut found = BTreeMap::new();
    walk(root, root, &mut found);
    found
}

/// Adds what `folder` holds to `found`.
fn walk(root: &Path, folder: &Path, found: &mut BTreeMap<String, Node>) {
    let mut children: Vec<PathBuf> = fs::read_dir(folder)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .map(|child| child.map(|child| child.path()))
        .collect::<Result<_, _>>()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    children.sort();
    for child in children {
        let name = child
            .strip_prefix(root)
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .to_string_lossy()
            .into_owned();
        let metadata =
            fs::symlink_metadata(&child).unwrap_or_else(|error| panic!("{}", said(&error)));
        if metadata.file_type().is_symlink() {
            let target = fs::read_link(&child).unwrap_or_else(|error| panic!("{}", said(&error)));
            found.insert(name, Node::Link(target.as_os_str().as_bytes().to_vec()));
        } else if metadata.is_dir() {
            found.insert(name, Node::Folder);
            walk(root, &child, found);
        } else {
            let content = fs::read(&child).unwrap_or_else(|error| panic!("{}", said(&error)));
            found.insert(name, Node::File(content));
        }
    }
}

/// The permission bits of `path`.
pub(crate) fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .permissions()
        .mode()
        & 0o7777
}

/// The reader the tests open archives by: this crate's program, as cargo
/// built it for them.
pub(crate) fn reader() -> Reader {
    Reader::at(env!("CARGO_BIN_EXE_atomos-archive-reader"))
}

/// The archive at `path`, opened with the default limits.
pub(crate) fn opened(path: &Path) -> Archive {
    reading::open(&reader(), path, &Limits::default(), &Control::new())
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)))
}

/// A new archive of `format` at `target` holding what `paths` hold, at the
/// archive's root.
pub(crate) fn created(target: &Path, format: Format, paths: &[PathBuf]) {
    let additions = sources::gathered(paths, &Name::root(), &Limits::default(), &Control::new())
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .additions;
    writing::create(
        target,
        format,
        Level::Fast,
        &additions,
        &Utc,
        &Control::new(),
    )
    .unwrap_or_else(|error| panic!("{}: {}", target.display(), said(&error)));
}

/// The member's name `name`, read normalised within the default bounds.
pub(crate) fn member_name(name: &str) -> Name {
    Name::read(name.as_bytes(), Form::Normalised, Bounds::default())
        .unwrap_or_else(|refusal| panic!("{name}: {refusal:?}"))
}

/// A tar archive at `path` of `members`, each a header and the data it
/// says it has, written by atomos's own writer in PAX's format.
pub(crate) fn tar_at(path: &Path, members: &[(tar::Header<'_>, &[u8])]) {
    let mut writer = tar::Writer::new(Vec::new(), tar::Format::Pax);
    for (header, data) in members {
        writer
            .put(header, &mut &**data)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let bytes = writer
        .finish()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    fs::write(path, bytes).unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// A ZIP archive at `path` of `entries`, each a header and its data.
pub(crate) fn zip_at(path: &Path, entries: &[(zip::Header<'_>, &[u8])]) {
    let mut writer =
        zip::Writer::new(fs::File::create(path).unwrap_or_else(|error| panic!("{}", said(&error))))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    for (header, data) in entries {
        writer
            .put(
                header,
                &mut &**data,
                u64::try_from(data.len()).unwrap_or(u64::MAX),
            )
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    writer
        .finish()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// Answers taken from a reader's messages: the messages received, owned,
/// and how many of their answers were taken -- an answer borrows its data
/// from its message (`protocol::Answer::read_at`).
#[derive(Debug, Default)]
pub(crate) struct Taken {
    /// The messages.
    messages: Vec<Vec<u8>>,
    /// The answers of them taken.
    count: usize,
}

impl Taken {
    /// The answers of the messages `next` receives up to the first that
    /// `last` is true of, that one with them, or every one where `next`
    /// receives none first.
    pub(crate) fn until(
        mut next: impl FnMut() -> Option<Vec<u8>>,
        last: impl Fn(&Answer<'_>) -> bool,
    ) -> Self {
        let mut taken = Self::default();
        while let Some(message) = next() {
            let answers = Answer::read_message(&message).expect("answers that read");
            let ended = answers.iter().position(&last);
            taken.count += ended.map_or(answers.len(), |at| at + 1);
            taken.messages.push(message);
            if ended.is_some() {
                break;
            }
        }
        taken
    }

    /// The answers taken, in their order.
    pub(crate) fn answers(&self) -> Vec<Answer<'_>> {
        self.messages
            .iter()
            .flat_map(|message| Answer::read_message(message).expect("answers that read"))
            .take(self.count)
            .collect()
    }
}
