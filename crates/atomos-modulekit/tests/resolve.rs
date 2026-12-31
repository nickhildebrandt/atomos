// SPDX-License-Identifier: Apache-2.0

//! A path resolved through the links of an image tree
//! ([`Rootfs::resolve`]).
//!
//! The reference is the kernel the image will run on: the same tree laid in
//! a directory and walked by `openat2(2)` with `RESOLVE_IN_ROOT`, the walk
//! the resolution's documentation says it is -- `O_PATH`, with
//! `O_NOFOLLOW` where the last component is kept, the key read back from
//! the descriptor's name in `/proc/self/fd`, and `O_CREAT` asked where the
//! last component is not there, for the key a write there makes. Where the
//! kernel cannot be asked -- a link with an empty target, which no Linux
//! filesystem holds; what the walk records it read -- the specification
//! decides.

use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;

use atomos_modulekit::rootfs::{
    Content, Entry, LastComponent, MAXSYMLINKS, Resolved, Rootfs, Unresolvable,
};
use atomos_syscall::fs::{self, CWD, Mode, OFlags, ResolveFlags};
use atomos_syscall_process::Errno;
use proptest::prelude::*;
use proptest::sample::{Index, select};

/// A tree, laid in a directory of its own as the image lays it.
struct Laid {
    /// The directory, removed when the test ends.
    _directory: tempfile::TempDir,
    /// Its path, as the kernel names it.
    root: PathBuf,
    /// Its descriptor, the root of every walk.
    descriptor: OwnedFd,
}

impl Laid {
    /// `entries` laid: each directory, file and symbolic link as it is, and
    /// each hard link as another name for its file.
    fn of(entries: &BTreeMap<String, Entry>) -> Self {
        let directory = tempfile::Builder::new()
            .prefix("atomos-modulekit-resolve-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory");
        let root = std::fs::canonicalize(directory.path()).expect("its path");
        let mut names = Vec::new();
        for (key, entry) in entries {
            let at = root.join(key);
            match &entry.content {
                Content::Directory => std::fs::create_dir(&at),
                Content::File(bytes) => std::fs::write(&at, bytes),
                Content::Symlink(target) => std::os::unix::fs::symlink(target, &at),
                Content::HardLink(file) => {
                    names.push((root.join(file), at));
                    Ok(())
                }
            }
            .unwrap_or_else(|error| panic!("{key}: {}", atomos_error::said(&error)));
        }
        for (file, name) in names {
            atomos_testkit::links::hard(&file, &name).expect("another name");
        }
        let descriptor = fs::open(&root, OFlags::PATH | OFlags::DIRECTORY, Mode::empty())
            .expect("the root opened");
        Self {
            _directory: directory,
            root,
            descriptor,
        }
    }

    /// The key of what `found` is open on: its name below the root.
    fn key_of(&self, found: &OwnedFd) -> String {
        let name = fs::readlinkat(CWD, format!("/proc/self/fd/{}", found.as_raw_fd()))
            .expect("the descriptor's name");
        name.strip_prefix(&self.root)
            .expect("below the root")
            .to_str()
            .expect("a name of the tests'")
            .to_owned()
    }

    /// `path` walked by the kernel, its last component followed or kept.
    fn walk(&self, path: &str, last: LastComponent) -> Walked {
        let kept = match last {
            LastComponent::Follow => OFlags::empty(),
            LastComponent::Keep => OFlags::NOFOLLOW,
        };
        // Each asked once: a walk the kernel does not answer is judged
        // without it ([`agree`]).
        let open = |resolve| {
            fs::openat2(
                &self.descriptor,
                path,
                OFlags::PATH | kept,
                Mode::empty(),
                resolve,
            )
        };
        match open(ResolveFlags::IN_ROOT) {
            Ok(found) => match open(ResolveFlags::IN_ROOT | ResolveFlags::NO_SYMLINKS) {
                Err(Errno::AGAIN) => Walked::Unanswered,
                without => Walked::At {
                    key: self.key_of(&found),
                    inode: fs::fstat(&found).expect("its status").st_ino,
                    without_links: without.is_ok(),
                },
            },
            // Nothing at the last component, or nothing on the way: a
            // write tells them apart, as it makes the one and not the other.
            Err(Errno::NOENT) => {
                let exclusive = match last {
                    LastComponent::Follow => OFlags::empty(),
                    LastComponent::Keep => OFlags::EXCL,
                };
                match fs::openat2(
                    &self.descriptor,
                    path,
                    OFlags::CREATE | OFlags::WRONLY | exclusive,
                    Mode::RUSR | Mode::WUSR,
                    ResolveFlags::IN_ROOT,
                ) {
                    Ok(made) => {
                        let key = self.key_of(&made);
                        std::fs::remove_file(self.root.join(&key)).expect("taken back");
                        Walked::Made(key)
                    }
                    // A name ending in a slash names a directory, which
                    // O_CREAT does not make: it is not there either.
                    Err(Errno::NOENT | Errno::ISDIR) => Walked::Missing,
                    Err(Errno::AGAIN) => Walked::Unanswered,
                    Err(other) => Walked::Refused(other),
                }
            }
            Err(Errno::AGAIN) => Walked::Unanswered,
            Err(Errno::LOOP) => Walked::Loop,
            Err(Errno::NOTDIR) => Walked::NotDirectory,
            Err(other) => Walked::Refused(other),
        }
    }

    /// The inode of the entry at `key`.
    fn inode(&self, key: &str) -> u64 {
        fs::stat(self.root.join(key)).expect("its status").st_ino
    }
}

/// What the kernel's walk of a path answered.
#[derive(Debug, PartialEq, Eq)]
enum Walked {
    /// Something is at this key.
    At {
        /// The key.
        key: String,
        /// The inode there.
        inode: u64,
        /// Whether the walk reaches it without following a link.
        without_links: bool,
    },
    /// Nothing is at this key, and a write makes it there.
    Made(String),
    /// `ELOOP`.
    Loop,
    /// `ENOENT`, of a component on the way.
    Missing,
    /// `ENOTDIR`.
    NotDirectory,
    /// `EAGAIN`, no answer: with `RESOLVE_IN_ROOT`, openat2(2) refuses a
    /// walk through `..` while anything on the machine renames or mounts,
    /// as it cannot tell that the walk stayed below the root -- every time,
    /// while mounts change fast enough (measurement 0453).
    Unanswered,
    /// Any other refusal, which no resolution answers.
    Refused(Errno),
}

/// Whether the tree's resolution of `path` and the kernel's walk of the
/// same tree laid agree: the same key, the same file behind a second name,
/// links followed where the kernel needs them, and the same refusal.
///
/// Where the kernel refuses with `ELOOP`, the case is judged by
/// `path_resolution(7)`'s bound instead, with the links counted by the test
/// itself over the entries it laid ([`counted`]), independent of the
/// tree's walk: past forty, the tree refuses as a loop; at forty or fewer,
/// it ends where the test's own walk ends. The kernel's `ELOOP` is no
/// verdict there, as the kernel refuses forty links on XFS, twenty-one on
/// tmpfs, while a mount changes anywhere on the machine (measurement
/// 0453), and no namespace of the test's own keeps that away; nor is its
/// `EAGAIN`, which is no answer at all ([`Walked::Unanswered`]), and is
/// judged the same way. The kernel is asked once, as for every other
/// answer, and stays the reference wherever it answers otherwise: there
/// the test's own walk ends where the kernel's does too, so that the count
/// that judges a refusal is itself held to the kernel in every case it can
/// be.
fn agree(
    tree: &Rootfs,
    entries: &BTreeMap<String, Entry>,
    laid: &Laid,
    path: &str,
    last: LastComponent,
) -> Result<(), String> {
    let ours = tree.resolve(path, last);
    let kernel = laid.walk(path, last);
    let own = counted(entries, path, last);
    let agreed = if matches!(
        kernel,
        Walked::Loop | Walked::Refused(Errno::LOOP) | Walked::Unanswered
    ) {
        ends_where(&ours, &own, entries)
    } else {
        agrees(&ours, &kernel, entries, laid) && walks_alike(&own, &kernel)
    };
    if agreed {
        Ok(())
    } else {
        Err(format!(
            "{path:?} {last:?}: the tree answers {ours:?}, the kernel {kernel:?}, the test's own walk {own:?}, in {entries:?}"
        ))
    }
}

/// Whether the test's own walk `own` ends where the kernel's walk `kernel`
/// ends, wherever the kernel answers, and other than with `ELOOP`.
fn walks_alike(own: &Counted, kernel: &Walked) -> bool {
    match (own, kernel) {
        (Counted::At(own), Walked::At { key, .. }) | (Counted::Made(own), Walked::Made(key)) => {
            own == key
        }
        (Counted::Missing, Walked::Missing) | (Counted::NotDirectory, Walked::NotDirectory) => true,
        _ => false,
    }
}

/// Whether the tree's resolution `ours` ends where the test's own walk
/// `counted` of `entries` ends.
fn ends_where(
    ours: &Result<Resolved, Unresolvable>,
    counted: &Counted,
    entries: &BTreeMap<String, Entry>,
) -> bool {
    match (ours, counted) {
        (Ok(resolved), Counted::At(key)) => resolved.key == *key,
        (Ok(resolved), Counted::Made(key)) => {
            resolved.key == *key && !entries.contains_key(key) && resolved.file.is_none()
        }
        (Err(Unresolvable::Loop { links, .. }), Counted::Loop) => links.len() == MAXSYMLINKS + 1,
        (Err(Unresolvable::Missing { .. }), Counted::Missing)
        | (Err(Unresolvable::NotDirectory { .. }), Counted::NotDirectory) => true,
        _ => false,
    }
}

/// Where a walk of the laid tree ends, as the test counts it itself
/// ([`counted`]).
#[derive(Debug, PartialEq, Eq)]
enum Counted {
    /// Something is at this key.
    At(String),
    /// Nothing is at this key, the last component, and a write makes it.
    Made(String),
    /// More than [`MAXSYMLINKS`] links followed.
    Loop,
    /// A component on the way is not there.
    Missing,
    /// A component on the way is no directory.
    NotDirectory,
}

/// Where `path` ends in the tree of `entries`, walked by the test itself as
/// `path_resolution(7)` walks it with `RESOLVE_IN_ROOT`, and as
/// [`Laid::walk`] asks the kernel: from the root, a link's absolute target
/// and `..` at the root both kept at the root; a link followed wherever a
/// directory is needed, as the last component where `last` follows or a
/// slash ends the path, and every link followed counted, the walk refused
/// past [`MAXSYMLINKS`]; a last component not there made where a write
/// makes it, unless a slash ends the path.
fn counted(entries: &BTreeMap<String, Entry>, path: &str, last: LastComponent) -> Counted {
    let mut walk = OwnWalk {
        entries,
        followed: 0,
    };
    match walk.walk("", path, last == LastComponent::Follow) {
        Ok(Ended::Existing(key)) => Counted::At(key),
        Ok(Ended::Absent(key)) => Counted::Made(key),
        Err(stopped) => stopped,
    }
}

/// The test's own walk of a tree's entries ([`counted`]).
struct OwnWalk<'a> {
    /// What the tree holds, by key.
    entries: &'a BTreeMap<String, Entry>,
    /// The links followed so far.
    followed: usize,
}

/// Where a part of a walk ended.
enum Ended {
    /// At this key, which is there.
    Existing(String),
    /// At this key, a last component that is not there.
    Absent(String),
}

impl OwnWalk<'_> {
    /// `path` walked from the directory at key `at` -- the root where it is
    /// absolute -- its last component followed where it is a link and
    /// `follow` says so, or a slash ends it.
    fn walk(&mut self, at: &str, path: &str, follow: bool) -> Result<Ended, Counted> {
        let trailing = path.ends_with('/');
        let components: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
        let mut current = if path.starts_with('/') {
            String::new()
        } else {
            at.to_owned()
        };
        for (index, component) in components.iter().enumerate() {
            let last = index + 1 == components.len() && !trailing;
            match *component {
                "." => continue,
                ".." => {
                    current = current
                        .rsplit_once('/')
                        .map_or_else(String::new, |(parent, _)| parent.to_owned());
                    continue;
                }
                _ => {}
            }
            let key = if current.is_empty() {
                (*component).to_owned()
            } else {
                format!("{current}/{component}")
            };
            match self.entries.get(&key).map(|entry| &entry.content) {
                None if last => return Ok(Ended::Absent(key)),
                None => return Err(Counted::Missing),
                Some(Content::Directory) => current = key,
                Some(Content::File(_) | Content::HardLink(_)) if last => {
                    return Ok(Ended::Existing(key));
                }
                Some(Content::File(_) | Content::HardLink(_)) => return Err(Counted::NotDirectory),
                Some(Content::Symlink(_)) if last && !follow => return Ok(Ended::Existing(key)),
                Some(Content::Symlink(target)) => {
                    self.followed += 1;
                    if self.followed > MAXSYMLINKS {
                        return Err(Counted::Loop);
                    }
                    let ended = self.walk(&current, target, true)?;
                    if last {
                        return Ok(ended);
                    }
                    match ended {
                        Ended::Existing(reached)
                            if reached.is_empty()
                                || matches!(
                                    self.entries.get(&reached).map(|entry| &entry.content),
                                    Some(Content::Directory)
                                ) =>
                        {
                            current = reached;
                        }
                        Ended::Existing(_) => return Err(Counted::NotDirectory),
                        Ended::Absent(_) => return Err(Counted::Missing),
                    }
                }
            }
        }
        Ok(Ended::Existing(current))
    }
}

/// Whether the tree's resolution `ours` and the kernel's walk `kernel` of
/// `entries` laid in `laid` are the same answer, as [`agree`] says.
fn agrees(
    ours: &Result<Resolved, Unresolvable>,
    kernel: &Walked,
    entries: &BTreeMap<String, Entry>,
    laid: &Laid,
) -> bool {
    match (ours, kernel) {
        (
            Ok(resolved),
            Walked::At {
                key,
                inode,
                without_links,
            },
        ) => {
            resolved.key == *key
                && (key.is_empty() || entries.contains_key(key))
                && resolved
                    .file
                    .as_ref()
                    .is_none_or(|file| laid.inode(file) == *inode)
                && resolved.links.is_empty() == *without_links
        }
        (Ok(resolved), Walked::Made(key)) => {
            resolved.key == *key && !entries.contains_key(key) && resolved.file.is_none()
        }
        (Err(Unresolvable::Loop { links, .. }), Walked::Loop) => links.len() == MAXSYMLINKS + 1,
        (Err(Unresolvable::Missing { .. }), Walked::Missing)
        | (Err(Unresolvable::NotDirectory { .. }), Walked::NotDirectory) => true,
        _ => false,
    }
}

/// A link, as a tree holds one.
fn link(target: &str) -> Entry {
    Entry {
        content: Content::Symlink(target.to_owned()),
        ..Entry::file(Vec::new(), 0o777)
    }
}

/// Another name for the file at `file`.
fn second_name(file: &str) -> Entry {
    Entry {
        content: Content::HardLink(file.to_owned()),
        ..Entry::file(Vec::new(), 0o644)
    }
}

/// A tree of `listed`, held to what a tree is, with what it holds.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn tree(listed: &[(&str, Entry)]) -> (Rootfs, BTreeMap<String, Entry>) {
    let entries: BTreeMap<String, Entry> = listed
        .iter()
        .map(|(key, entry)| ((*key).to_owned(), entry.clone()))
        .collect();
    (Rootfs::seeded(entries.clone()).expect("a tree"), entries)
}

/// The key `path` resolves to in `tree`, or a panic naming why not.
fn key(tree: &Rootfs, path: &str, last: LastComponent) -> String {
    tree.resolve(path, last)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .key
}

/// A chain of `length` links in the root, `l1` to `l<length>`, each to the
/// next, the last to `end`.
fn chain(length: usize, end: &str) -> Vec<(String, Entry)> {
    (1..=length)
        .map(|at| {
            let next = if at == length {
                end.to_owned()
            } else {
                format!("l{}", at + 1)
            };
            (format!("l{at}"), link(&next))
        })
        .collect()
}

/// Verifies: REQ-ENGINE-4. Technique: partition. Oracle: specification.
#[test]
fn a_path_resolves_through_relative_absolute_and_upward_links_as_the_kernel_walks() {
    let (tree, _) = tree(&[
        ("bin", link("usr/bin")),
        ("lib64", link("/usr/lib64")),
        ("usr", Entry::directory(0o755)),
        ("usr/bin", Entry::directory(0o755)),
        ("usr/bin/sh", link("dash")),
        ("usr/bin/dash", Entry::file(b"dash".to_vec(), 0o755)),
        ("usr/lib", Entry::directory(0o755)),
        ("usr/lib64", link("lib")),
        ("usr/sbin", link("../usr/bin")),
        ("etc", Entry::directory(0o755)),
        ("etc/up", link("../../../usr")),
    ]);
    let (follow, keep) = (LastComponent::Follow, LastComponent::Keep);
    // A relative link from the directory that holds it; an absolute one
    // from the root; one that names its own parent.
    assert_eq!(key(&tree, "/bin/dash", keep), "usr/bin/dash");
    assert_eq!(key(&tree, "/lib64/ld.so", keep), "usr/lib/ld.so");
    assert_eq!(key(&tree, "/usr/sbin/dash", keep), "usr/bin/dash");
    // With or without its leading slash; an empty component is none.
    assert_eq!(key(&tree, "bin//dash", keep), "usr/bin/dash");
    // `..` above the root is the root, in a path and in a link.
    assert_eq!(key(&tree, "/../../bin/dash", keep), "usr/bin/dash");
    assert_eq!(key(&tree, "/etc/up/bin", keep), "usr/bin");
    // `..` is the parent of the directory reached, after its links: below
    // `/lib64` is `usr/lib`, whose parent is `usr`.
    assert_eq!(key(&tree, "/lib64/../bin", keep), "usr/bin");
    assert_eq!(key(&tree, "/usr/./bin/.", keep), "usr/bin");
    assert_eq!(key(&tree, "/", keep), "");
    assert_eq!(key(&tree, "/..", follow), "");
    // The last component followed or kept, as asked.
    let followed = tree.resolve("/bin/sh", follow).expect("resolved");
    assert_eq!(followed.key, "usr/bin/dash");
    assert_eq!(
        followed.links,
        [
            ("bin".to_owned(), "usr/bin".to_owned()),
            ("usr/bin/sh".to_owned(), "dash".to_owned())
        ]
    );
    let kept = tree.resolve("/bin/sh", keep).expect("resolved");
    assert_eq!(kept.key, "usr/bin/sh");
    assert_eq!(kept.links, [("bin".to_owned(), "usr/bin".to_owned())]);
    // A trailing slash asks for a directory, and follows a link to one even
    // where the last component is kept.
    assert_eq!(key(&tree, "/bin", keep), "bin");
    assert_eq!(key(&tree, "/bin/", keep), "usr/bin");
}

/// Verifies: REQ-ENGINE-4. Technique: partition. Oracle: specification.
#[test]
fn a_last_component_that_is_not_there_is_keyed_where_a_write_makes_it() {
    let (tree, _) = tree(&[
        ("usr", Entry::directory(0o755)),
        ("usr/bin", Entry::directory(0o755)),
        ("bin", link("usr/bin")),
        ("usr/bin/editor", link("/etc/alternatives/editor")),
        ("etc", Entry::directory(0o755)),
        ("etc/alternatives", Entry::directory(0o755)),
    ]);
    assert_eq!(key(&tree, "/bin/new", LastComponent::Keep), "usr/bin/new");
    assert_eq!(key(&tree, "/bin/new", LastComponent::Follow), "usr/bin/new");
    // Through a link that names nothing yet, as O_CREAT writes through it;
    // and the link itself, kept.
    assert_eq!(
        key(&tree, "/bin/editor", LastComponent::Follow),
        "etc/alternatives/editor"
    );
    assert_eq!(
        key(&tree, "/bin/editor", LastComponent::Keep),
        "usr/bin/editor"
    );
}

/// Verifies: REQ-ENGINE-5. Technique: partition. Oracle: specification.
#[test]
fn a_component_on_the_way_that_is_missing_or_no_directory_is_refused_naming_it() {
    let (tree, _) = tree(&[
        ("etc", Entry::directory(0o755)),
        ("etc/motd", Entry::file(b"welcome".to_vec(), 0o644)),
        ("etc/again", second_name("etc/motd")),
        ("motd", link("etc/motd")),
        ("nowhere", link("gone")),
        ("empty", link("")),
    ]);
    let refused = |path: &str, last| tree.resolve(path, last).expect_err(path);
    let followed = |links: &[(&str, &str)]| -> Vec<(String, String)> {
        links
            .iter()
            .map(|(key, target)| ((*key).to_owned(), (*target).to_owned()))
            .collect()
    };
    let missing = |path: &str, component: &str, links| Unresolvable::Missing {
        path: path.to_owned(),
        component: component.to_owned(),
        links: followed(links),
    };
    let not_directory = |path: &str, component: &str, what, links| Unresolvable::NotDirectory {
        path: path.to_owned(),
        component: component.to_owned(),
        what,
        links: followed(links),
    };
    let follow = LastComponent::Follow;
    assert_eq!(refused("/opt/x", follow), missing("/opt/x", "opt", &[]));
    assert_eq!(
        refused("/opt/../etc", follow),
        missing("/opt/../etc", "opt", &[])
    );
    // A link on the way to nothing: the walk stops where its target does,
    // and says the link it came by.
    assert_eq!(
        refused("/nowhere/x", follow),
        missing("/nowhere/x", "gone", &[("nowhere", "gone")])
    );
    assert_eq!(
        refused("/etc/motd/x", follow),
        not_directory("/etc/motd/x", "etc/motd", "a file", &[])
    );
    assert_eq!(
        refused("/etc/again/x", follow),
        not_directory("/etc/again/x", "etc/again", "a hard link", &[])
    );
    assert_eq!(
        refused("/motd/x", follow),
        not_directory("/motd/x", "etc/motd", "a file", &[("motd", "etc/motd")])
    );
    // A trailing slash after a file, kept or followed.
    assert_eq!(
        refused("/etc/motd/", LastComponent::Keep),
        not_directory("/etc/motd/", "etc/motd", "a file", &[])
    );
    // A link with an empty target names nothing: on the way, and as the
    // last component followed. Kept, it is the link.
    let empty = Unresolvable::Empty {
        path: "/empty/x".to_owned(),
        links: followed(&[("empty", "")]),
    };
    assert_eq!(refused("/empty/x", LastComponent::Keep), empty);
    assert_eq!(
        refused("/empty", follow),
        Unresolvable::Empty {
            path: "/empty".to_owned(),
            links: followed(&[("empty", "")]),
        }
    );
    assert_eq!(key(&tree, "/empty", LastComponent::Keep), "empty");
    // Each said with the path, the part that ended the walk and the links
    // that led there; each names nothing in the tree, which a caller may
    // take as no file there.
    for (error, said) in [
        (
            missing("/opt/x", "opt", &[]),
            r#"rootfs: "/opt/x" does not resolve: it passes through /opt, which is not there"#,
        ),
        (
            missing("/nowhere/x", "gone", &[("nowhere", "gone")]),
            r#"rootfs: "/nowhere/x" does not resolve: it passes through /gone, which is not there, by way of /nowhere -> gone"#,
        ),
        (
            not_directory("/motd/x", "etc/motd", "a file", &[("motd", "etc/motd")]),
            r#"rootfs: "/motd/x" does not resolve: it passes through /etc/motd, which is a file and no directory, by way of /motd -> etc/motd"#,
        ),
        (
            empty,
            r#"rootfs: "/empty/x" does not resolve: it follows /empty -> , the last a symbolic link with an empty target, which names nothing"#,
        ),
    ] {
        assert_eq!(error.to_string(), said);
        assert!(error.names_nothing(), "{}", atomos_error::said(&error));
    }
}

/// Verifies: REQ-ENGINE-5. Technique: boundary. Oracle: reference.
#[test]
fn forty_links_are_followed_and_the_forty_first_is_refused_as_the_kernel_refuses_it() {
    for (length, end) in [(MAXSYMLINKS, "d"), (MAXSYMLINKS + 1, "d")] {
        let mut listed = chain(length, end);
        listed.push(("d".to_owned(), Entry::directory(0o755)));
        let listed: Vec<(&str, Entry)> = listed
            .iter()
            .map(|(key, entry)| (key.as_str(), entry.clone()))
            .collect();
        let (tree, entries) = tree(&listed);
        let laid = Laid::of(&entries);
        for path in ["/l1", "/l1/x", "/l1/."] {
            for last in [LastComponent::Follow, LastComponent::Keep] {
                agree(&tree, &entries, &laid, path, last).unwrap_or_else(|why| panic!("{why}"));
            }
        }
        // The tree held to the bound on its own, every path and either last
        // component, so that no refusal the kernel says while mounts change
        // can agree with a tree that refuses too early; and the test's own
        // count, which judges such a refusal, held to the target the chain
        // was built to: `end`, at forty links, and a loop past them.
        for path in ["/l1", "/l1/x", "/l1/."] {
            for last in [LastComponent::Follow, LastComponent::Keep] {
                let resolved = tree.resolve(path, last);
                let looped = matches!(
                    &resolved,
                    Err(Unresolvable::Loop { links, .. }) if links.len() == MAXSYMLINKS + 1
                );
                let kept_link = path == "/l1" && last == LastComponent::Keep;
                assert_eq!(
                    looped,
                    length > MAXSYMLINKS && !kept_link,
                    "{path:?} {last:?}: {resolved:?}"
                );
                let reached = if kept_link {
                    Counted::At("l1".to_owned())
                } else if length > MAXSYMLINKS {
                    Counted::Loop
                } else if path == "/l1/x" {
                    Counted::Made(format!("{end}/x"))
                } else {
                    Counted::At(end.to_owned())
                };
                assert_eq!(counted(&entries, path, last), reached, "{path:?} {last:?}");
            }
        }
        let followed = tree.resolve("/l1", LastComponent::Follow);
        if length == MAXSYMLINKS {
            let resolved = followed.expect("forty followed");
            assert_eq!(resolved.key, "d");
            assert_eq!(resolved.links.len(), MAXSYMLINKS);
        } else {
            let Err(Unresolvable::Loop { path, links }) = followed else {
                panic!("{followed:?}");
            };
            assert_eq!(path, "/l1");
            assert_eq!(links.len(), MAXSYMLINKS + 1, "the one refused, last");
            assert_eq!(links.last(), Some(&("l41".to_owned(), "d".to_owned())));
        }
    }
    // A loop of one link, said once, and a fault of the tree, not nothing.
    let (tree, entries) = tree(&[("loop", link("loop"))]);
    agree(
        &tree,
        &entries,
        &Laid::of(&entries),
        "/loop/x",
        LastComponent::Keep,
    )
    .unwrap_or_else(|why| panic!("{why}"));
    let looped = tree
        .resolve("/loop/x", LastComponent::Keep)
        .expect_err("a loop");
    assert_eq!(
        looped.to_string(),
        r#"rootfs: "/loop/x" does not resolve: it follows more than the 40 symbolic links Linux follows, through /loop -> loop"#
    );
    assert!(!looped.names_nothing(), "a fault of the tree");
}

/// Verifies: REQ-ENGINE-4. Technique: partition. Oracle: reference.
#[test]
fn a_second_name_resolves_to_itself_and_names_the_file_it_is_another_name_for() {
    let (tree, entries) = tree(&[
        ("usr", Entry::directory(0o755)),
        ("usr/bin", Entry::directory(0o755)),
        ("usr/bin/perl", Entry::file(b"perl".to_vec(), 0o755)),
        ("usr/bin/perl5", second_name("usr/bin/perl")),
        ("bin", link("usr/bin")),
    ]);
    let laid = Laid::of(&entries);
    for path in ["/bin/perl5", "/bin/perl", "/bin"] {
        for last in [LastComponent::Follow, LastComponent::Keep] {
            agree(&tree, &entries, &laid, path, last).unwrap_or_else(|why| panic!("{why}"));
        }
    }
    let second = tree
        .resolve("/bin/perl5", LastComponent::Follow)
        .expect("resolved");
    assert_eq!(second.key, "usr/bin/perl5");
    assert_eq!(second.file.as_deref(), Some("usr/bin/perl"));
    assert_eq!(second.holder(), "usr/bin/perl");
    let first = tree
        .resolve("/bin/perl", LastComponent::Follow)
        .expect("resolved");
    assert_eq!(first.file, None);
    assert_eq!(first.holder(), "usr/bin/perl");
}

/// Verifies: REQ-ENGINE-6. Technique: partition. Oracle: specification.
#[test]
fn a_walk_reads_each_link_it_follows_and_the_entry_or_the_component_that_ends_it() {
    let (mut tree, _) = tree(&[
        ("usr", Entry::directory(0o755)),
        ("usr/bin", Entry::directory(0o755)),
        ("usr/bin/dash", Entry::file(b"dash".to_vec(), 0o755)),
        ("bin", link("usr/bin")),
        ("sbin", link("usr/sbin")),
        ("loop", link("loop")),
    ]);
    let record = tree.recorded();
    let read = |tree: &mut Rootfs, path: &str| {
        record
            .take_looked_at(tree)
            .expect("in its record's custody");
        let answered = tree.resolve(path, LastComponent::Follow).is_ok();
        let looked = record
            .take_looked_at(tree)
            .expect("in its record's custody");
        assert!(!looked.everything, "{path}: one path, not the tree");
        (answered, looked.paths.into_iter().collect::<Vec<_>>())
    };
    // An entry reached; a component that is not there; a loop; the root,
    // which is no entry.
    assert_eq!(
        read(&mut tree, "/bin/dash"),
        (true, vec!["bin".to_owned(), "usr/bin/dash".to_owned()])
    );
    assert_eq!(
        read(&mut tree, "/sbin/x"),
        (false, vec!["sbin".to_owned(), "usr/sbin".to_owned()])
    );
    assert_eq!(read(&mut tree, "/loop"), (false, vec!["loop".to_owned()]));
    assert_eq!(read(&mut tree, "/.."), (true, Vec::new()));
    // What the step wrote itself is its own work, not a read.
    tree.write("/usr/bin/new", b"", 0o755).expect("written");
    assert_eq!(read(&mut tree, "/bin/new"), (true, vec!["bin".to_owned()]));
}

/// The names a generated tree and its paths are made of.
const NAMES: [&str; 3] = ["a", "b", "c"];

/// A path, or a link's target: names, `.` and `..`, absolute or not,
/// perhaps with a doubled or a trailing slash. Never empty: a link cannot
/// hold an empty target on disk, and the kernel walks no empty path.
fn a_path() -> impl Strategy<Value = String> {
    let component = prop_oneof![6 => select(NAMES.to_vec()), 1 => Just("."), 2 => Just("..")];
    (
        any::<bool>(),
        proptest::collection::vec(component, 0..5),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(|(absolute, components, doubled, trailing)| {
            let separator = if doubled { "//" } else { "/" };
            let mut path = components.join(separator);
            if absolute {
                path.insert(0, '/');
            }
            if trailing && !path.is_empty() && !path.ends_with('/') {
                path.push('/');
            }
            if path.is_empty() {
                ".".to_owned()
            } else {
                path
            }
        })
}

/// A tree of up to three levels of [`NAMES`]: directories, files, links to
/// any [`a_path`] -- chains and loops among them -- and second names of
/// files, every directory above an entry one.
fn a_tree() -> impl Strategy<Value = BTreeMap<String, Entry>> {
    let planned = (
        proptest::collection::vec(select(NAMES.to_vec()), 1..=3),
        0_u8..5,
        a_path(),
        any::<Index>(),
    );
    proptest::collection::vec(planned, 0..16).prop_map(|planned| {
        let mut entries = BTreeMap::new();
        for (parts, kind, target, file) in planned {
            let key = parts.join("/");
            let mut fits = !entries.contains_key(&key);
            for depth in 1..parts.len() {
                let above = parts[..depth].join("/");
                match entries.get(&above).map(|entry: &Entry| &entry.content) {
                    None => {
                        entries.insert(above, Entry::directory(0o755));
                    }
                    Some(Content::Directory) => {}
                    Some(_) => {
                        fits = false;
                        break;
                    }
                }
            }
            if !fits {
                continue;
            }
            let files: Vec<String> = entries
                .iter()
                .filter(|(_, entry)| matches!(entry.content, Content::File(_)))
                .map(|(key, _)| key.clone())
                .collect();
            let entry = match kind {
                0 => Entry::directory(0o755),
                1 | 2 => link(&target),
                3 if !files.is_empty() => second_name(file.get(&files)),
                _ => Entry::file(key.as_bytes().to_vec(), 0o644),
            };
            entries.insert(key, entry);
        }
        entries
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-ENGINE-4, REQ-ENGINE-5. Technique: property,
    /// differential. Oracle: reference.
    #[test]
    fn a_walk_through_a_generated_tree_lands_where_the_kernel_s_walk_lands(
        entries in a_tree(),
        paths in proptest::collection::vec(a_path(), 1..12),
    ) {
        #[expect(
            clippy::disallowed_methods,
            reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
        )]
        let tree = Rootfs::seeded(entries.clone()).expect("a tree");
        let laid = Laid::of(&entries);
        for path in &paths {
            for last in [LastComponent::Follow, LastComponent::Keep] {
                agree(&tree, &entries, &laid, path, last).map_err(TestCaseError::fail)?;
            }
        }
    }
}
